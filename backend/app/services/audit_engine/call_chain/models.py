"""Constants, regex patterns, dataclasses, and pure helpers for call supergraphs."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from ..blackboard.models import FunctionSummary

if TYPE_CHECKING:
    from pathlib import Path

EdgeKind = Literal[
    "direct",
    "polymorphic_impl",
    "di_binding",
    "middleware",
    "event_topic",
    "async_task",
    "callback",
    "rpc_call",
    "message_queue",
    "ambiguous_candidate",
]


GENERIC_UTILITY_NAMES = frozenset(
    {
        "log",
        "debug",
        "info",
        "warn",
        "error",
        "format",
        "str",
        "len",
        "toString",
        "print",
        "repr",
        "get",
        "set",
        "keys",
        "values",
        "items",
        "append",
        "push",
        "pop",
        "join",
        "split",
        "strip",
    }
)


_EDGE_COST: dict[str, float] = {
    "direct": 1.0,
    "middleware": 1.0,
    "di_binding": 1.05,
    "polymorphic_impl": 1.1,
    "async_task": 1.15,
    "callback": 1.15,
    "rpc_call": 1.2,
    "event_topic": 1.25,
    "message_queue": 1.25,
    "ambiguous_candidate": 1.6,
}


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


_DANGEROUS_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cmd_exec",
        re.compile(
            r"\b(?:subprocess\.(?:Popen|run|call|check_output|check_call)|"
            r"os\.(?:system|popen|exec\w*)|"
            r"child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)|"
            r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder|ProcessBuilder|"
            r"Process\.Start|"
            r"exec\.CommandContext|exec\.Command|syscall\.Exec|"
            r"shell_exec|passthru|proc_open|pcntl_exec)\s*\("
        ),
    ),
    (
        "code_eval",
        re.compile(
            r"\b(?:eval|exec|Function|compile|__import__|importlib\.import_module|"
            r"vm\.(?:runInNewContext|runInThisContext|runInContext|Script|compileFunction)|"
            r"ScriptEngine\.eval|GroovyShell\.evaluate|MVEL\.eval|"
            r"Class\.forName|get(?:Declared)?Method|URLClassLoader|"
            r"plugin\.Open|call_user_func_array|call_user_func|create_function|"
            r"ReflectionFunction|ReflectionMethod|assert)\s*\("
            r"|\.(?:evaluate|invoke)\s*\("
        ),
    ),
    (
        "ssti",
        re.compile(
            r"\b(?:render_template_string|jinja2\.Template|Environment\.from_string|from_string|"
            r"ejs\.render|pug\.(?:render|compile)|handlebars\.compile|nunjucks\.renderString|"
            r"lodash\.template|eta\.render|"
            r"SpelExpressionParser|parseExpression|Ognl\.getValue|OgnlUtil\.getValue|"
            r"Velocity\.evaluate|createTemplate)\s*\("
        ),
    ),
    (
        "deser",
        re.compile(
            r"\b(?:pickle\.loads?|marshal\.loads|shelve\.open|jsonpickle\.decode|"
            r"dill\.loads|cloudpickle\.loads|"
            r"yaml\.(?:load|unsafe_load|full_load)|js-yaml\.load|"
            r"unserialize|ObjectInputStream|readObject|readUnshared|XMLDecoder|"
            r"XStream\.fromXML|fromXML|Yaml\s*\(|JSON\.parseObject|HessianInput|readClassAndObject|"
            r"BinaryFormatter\.Deserialize|new\s+BinaryFormatter\s*\(\s*\)\.Deserialize)\s*\("
        ),
    ),
    (
        "jndi",
        re.compile(
            r"\b(?:InitialContext|Context)\.lookup\s*\("
            r"|\bDriverManager\.getConnection\s*\("
            r"|\b(?:ctx|jndi|context)\.lookup\s*\("
        ),
    ),
    (
        "archive_extract",
        re.compile(r"\b(?:tarfile\.open|shutil\.unpack_archive)\s*\(|\.extractall\s*\("),
    ),
    (
        "sql_exec",
        re.compile(
            r"\b(?:execute|executemany|raw|execQuery|query|whereRaw|mysqli_query|mysql_query|"
            r"SqlCommand|FromSqlRaw|ExecuteSqlRaw(?:Async)?)\s*\("
            r"|\b(?!Html\.)[A-Za-z_]\w*\.Raw\s*\("
            r"|\b(?i:[a-z_]*?(?:db|sql|tx|conn|gorm|stmt|pool|database|dao|pgx|sqlx))\."
            r"(?:Exec|ExecContext|Query|QueryRow|QueryContext|QueryRowContext)\s*\("
        ),
    ),
    (
        "ssrf",
        re.compile(
            r"\b(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|put|request)|"
            r"urllib\.request\.urlopen|fetch|axios\.(?:get|post|put|request)|"
            r"undici\.request|http\.(?:Get|Post|Head|PostForm|NewRequest|NewRequestWithContext)|"
            r"WebClient|RestTemplate|URL\.openConnection|curl_exec|"
            r"(?:new\s+)?HttpClient(?:\s*\(\s*\))?\.GetAsync|_?[Hh]ttp(?:Client)?\.GetAsync)\s*\("
        ),
    ),
    (
        "xss",
        re.compile(r"\bHtml\.Raw\s*\("),
    ),
    (
        "path_io",
        re.compile(
            r"\b(?:open|read_text|write_text|send_file|sendFile|os\.remove|unlink|"
            r"file_get_contents|file_put_contents|move_uploaded_file|fopen|readfile|"
            r"Files\.(?:readAllBytes|readString|readAllLines|newInputStream|newOutputStream|"
            r"newBufferedReader|newBufferedWriter|write|writeString|copy|move|delete|deleteIfExists)|"
            r"File\.(?:ReadAllText|ReadAllTextAsync|OpenRead|Open|WriteAllText|WriteAllTextAsync|ReadAllBytes|Delete)|"
            r"FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|"
            r"FileCopyUtils\.copy|"
            r"FileUtils\.(?:writeBytes|deleteFile|readFileToByteArray|readFileToString|"
            r"writeByteArrayToFile|writeStringToFile|copyFile|forceDelete)|"
            r"FileSystemResource|PathResource|ResourceUtils\.getFile|"
            r"os\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll)|"
            r"http\.ServeFile|"
            r"(?:c|ctx|context|echoCtx|ginCtx|fiberCtx)\.(?:File|SendFile))\s*\("
            r"|\.transferTo\s*\("
        ),
    ),
)


_SINK_FAMILY_META: dict[str, tuple[str, str]] = {
    "cmd_exec": ("CWE-78", "critical"),
    "code_eval": ("CWE-94", "critical"),
    "ssti": ("CWE-1336", "critical"),
    "deser": ("CWE-502", "critical"),
    "jndi": ("CWE-917", "critical"),
    "archive_extract": ("CWE-22", "high"),
    "sql_exec": ("CWE-89", "high"),
    "ssrf": ("CWE-918", "high"),
    "xss": ("CWE-79", "high"),
    "xxe": ("CWE-611", "high"),
    "path_io": ("CWE-22", "high"),
    "unsafe_mem": ("CWE-119", "high"),
}


_SAFE_SINK_LINE_RE = re.compile(
    r"(?:shell\s*=\s*False|SafeLoader|SafeConstructor|SimpleEvaluationContext|"
    r"allowed_classes['\"]?\s*=>\s*false|ObjectInputFilter)",
    re.I,
)


_SAFE_SQL_LITERAL = r"""(?:'[^'{}]*'|"(?:[^"{}$]|\$(?![A-Za-z_{]))*")"""


_SAFE_SQL_LINE_RE = re.compile(
    rf"""\b(?:execute|executemany|query|raw|whereRaw|Raw|select|Query|Exec|QueryRow|SqlCommand|FromSqlRaw|ExecuteSqlRaw(?:Async)?|sql_query)\s*\(\s*{_SAFE_SQL_LITERAL}\s*(?:,|\))"""
    rf"""|\bmysqli_query\s*\([^,]+,\s*{_SAFE_SQL_LITERAL}\s*\)"""
    rf"""|\b(?:QueryContext|ExecContext|QueryRowContext)\s*\(\s*[\w.]+(?:\(\s*\))?\s*,\s*{_SAFE_SQL_LITERAL}\s*(?:,|\))"""
)


_JINJA_IMPORT_RE = re.compile(r"\b(?:from\s+jinja2\b|import\s+jinja2\b)")


_JINJA_BARE_TEMPLATE_RE = re.compile(r"\bTemplate\s*\(")


_AUTH_GUARD_RE = re.compile(
    r"(?:require_auth|require_role|require_admin|verify_token|check_permission|"
    r"has_permission|is_authenticated|authorize|login_required|permission_required|"
    r"current_user|rbac|authz|HTTPException\s*\([^)]*(?:401|403)|"
    r"status_code\s*=\s*(?:401|403)|PermissionError|Unauthorized|Forbidden|"
    r"IsAuthenticated|IsAdminUser|IsAuthenticatedOrReadOnly|DjangoModelPermissions|"
    r"@UseGuards|AuthGuard|@PreAuthorize|@Secured|@RolesAllowed|hasAuthority|hasRole|"
    r"SecurityContextHolder|StatusUnauthorized|StatusForbidden|Gate::authorize|"
    r"\[Authorize\b|User\.IsInRole)",
    re.I,
)


_SANITIZER_RE = re.compile(
    r"(?:shell\s*=\s*False|shlex\.(?:quote|split)|os\.path\.realpath|commonpath|"
    r"html\.escape|markupsafe\.escape|escapeHtml|parameterized|PreparedStatement|"
    r"allowlist|whitelist|isinstance\s*\(|re\.fullmatch|json\.loads|"
    r"SimpleEvaluationContext|SafeConstructor|SafeLoader|"
    r"allowed_classes['\"]?\s*=>\s*false|ObjectInputFilter|"
    r"filepath\.Clean|filepath\.Base|strings\.HasPrefix|strconv\.(?:Atoi|ParseInt|ParseUint)|"
    r"\bbasename\s*\(|\bprepare\s*\(|bindParam|bindValue|escapeshellarg|\.safeParse\s*\(|"
    r"SqlParameter|FromSqlInterpolated|ExecuteSqlInterpolated|HtmlEncoder|"
    r"HttpUtility\.HtmlEncode|(?:int|Int32|Guid)\.TryParse|Path\.GetFileName|"
    r"DtdProcessing\.Prohibit|XmlResolver\s*=\s*null)",
    re.I,
)


_DYNAMIC_DISPATCH_RE = re.compile(
    r"(?:\bgetattr\s*\(|\bimportlib\b|\bReflect\.|\bcall_user_func(?:_array)?\s*\(|"
    r"\bClass\.forName\s*\(|\bget(?:Declared)?Method\s*\(|\.invoke\s*\()"
)


_PY_CLASS_RE = re.compile(r"^\s*class\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")


_TS_CLASS_RE = re.compile(
    r"\b(?:class|interface)\s+([A-Za-z_$][\w$]*)(?:<[^>]*>)?\s*(?:extends\s+([^{]+?))?(?:\s+implements\s+([^{]+))?\s*(?:\{|$)"
)


_JVM_CLASS_RE = re.compile(
    r"\b(?:class|interface|object)\s+([A-Za-z_]\w*)(?:<[^>]*>)?"
    r"(?:"
    r"(?:\s+extends\s+([^\s{:]+(?:\s+(?!implements\b)[^\s{:]+)*))?"
    r"(?:\s+implements\s+([^\s{:]+(?:\s+[^\s{:]+)*))?"
    r"|\s*:\s*([^\s{]+(?:\s+[^\s{]+)*)"
    r")\s*(?:\{|$)"
)


_GO_RECV_RE = re.compile(r"\(\s*[A-Za-z_]\w*\s+\*?([A-Za-z_]\w*)\s*\)")


_GO_IFACE_METHOD_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*\(")


_PY_SELF_ASSIGN_RE = re.compile(
    r"\bself\.([A-Za-z_]\w*)\s*(?::\s*([A-Za-z_][\w.]*))?\s*=\s*(?:([A-Za-z_]\w*)\s*\(|([A-Za-z_]\w*))?"
)


_PY_PARAM_TYPE_RE = re.compile(r"([A-Za-z_]\w*)\s*:\s*['\"]?([A-Za-z_][\w.]*)['\"]?(?:\[[^\]]*\])?")


_PY_DEPENDS_RE = re.compile(r"\b(?:Depends|Security)\s*\(\s*([A-Za-z_][\w.]*)")


_PY_VAR_NEW_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*(?::\s*([A-Za-z_][\w.]*))?\s*=\s*([A-Za-z_]\w*)\s*\("
)


_TS_FIELD_RE = re.compile(
    r"(?:(?:private|protected|public|readonly)\s+)+([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)"
)


_TS_THIS_NEW_RE = re.compile(r"\bthis\.([A-Za-z_$][\w$]*)\s*=\s*new\s+([A-Za-z_$][\w$]*)\s*\(")


_TS_VAR_NEW_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*=\s*new\s+([A-Za-z_$][\w$]*)\s*\("
)


_TS_USE_MW_RE = re.compile(r"\b(?:app|router|server|api)\d*\.use\s*\(([^)]+)\)")


_TS_ROUTE_ARGS_RE = re.compile(
    r"\b(?:app|router|server|api)\d*\.(?:get|post|put|patch|delete|all)\s*\(\s*['\"][^'\"]+['\"]\s*,([^)]+)\)"
)


_JVM_AUTOWIRED_RE = re.compile(
    r"@(?:Autowired|Inject|Resource)\s*(?:\([^)]*\))?\s*(?:\n\s*)*(?:private|protected|public)?\s*(?:final\s+)?([A-Za-z_]\w*)(?:<[^>]*>)?\s+([A-Za-z_]\w*)"
)


_JVM_FIELD_RE = re.compile(
    r"\b(?:private|protected|public)\s+(?:final\s+)?([A-Za-z_]\w*)(?:<[^>]*>)?\s+([A-Za-z_]\w*)\s*[;=]"
)


_EVENT_EMIT_RE = re.compile(r"\b(?:emit|publish|dispatch)\s*\(\s*['\"]([^'\"]{1,120})['\"]")


_EVENT_LISTEN_RE = re.compile(
    r"\b(?:on|subscribe|addEventListener)\s*\(\s*['\"]([^'\"]{1,120})['\"](?:\s*,\s*([A-Za-z_$][\w.$]*))?"
)


_RUST_IMPL_TRAIT_RE = re.compile(
    r"\bimpl(?:<[^>]*>)?\s+([A-Za-z_][\w:<>]*)\s+for\s+([A-Za-z_][\w:<>]*)"
)


_RUST_PARAM_RE = re.compile(r"^(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(.+)$", re.S)


_RUST_LET_ANN_RE = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*([^=;]+)=")


_RUST_LET_INIT_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*"
    r"(?:(?:Box|Arc|Rc)::new\s*\(\s*)?"
    r"([A-Za-z_][\w:]*)\s*(?:;|::|\{|\()"
)


_RUST_STRUCT_FIELD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?([A-Za-z_]\w*)\s*:\s*([^,}\n]+)")


_PHP_CLASS_RE = re.compile(
    r"\b(?:class|interface)\s+([A-Za-z_]\w*)"
    r"(?:\s+extends\s+([^{]+?))?(?:\s+implements\s+([^{]+))?\s*(?:\{|$)"
)


_PHP_PARAM_TYPE_RE = re.compile(
    r"(?:(?:private|protected|public|readonly)\s+)*\??([A-Za-z_\\][\w\\]*)\s+\$([A-Za-z_]\w*)"
)


_PHP_PROP_RE = re.compile(
    r"\b(?:private|protected|public|var)\s+(?:readonly\s+)?(?:static\s+)?"
    r"\??([A-Za-z_\\][\w\\]*)\s+\$([A-Za-z_]\w*)\s*[;=]"
)


_PHP_THIS_ASSIGN_RE = re.compile(
    r"\$this->([A-Za-z_]\w*)\s*=\s*(?:new\s+\\?([A-Za-z_\\][\w\\]*)\s*\(|\$([A-Za-z_]\w*))"
)


_CPP_CLASS_RE = re.compile(
    r"\b(?:class|struct)\s+([A-Za-z_]\w*)(?:\s+final)?\s*:\s*"
    r"([^\s{;]+(?:\s+[^\s{;]+)*)\s*(?:\{|$)"
)


_C_HEADER_EXTS = frozenset({".h", ".hh", ".hpp", ".hxx"})


_C_FNPTR_INIT_RE = re.compile(r"\.([A-Za-z_]\w*)\s*=\s*&?([A-Za-z_]\w*)")


_C_FNPTR_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)(?:\.|->)([A-Za-z_]\w*)\s*=\s*&?([A-Za-z_]\w*)\s*;"
)


_SPRING_PUB_NEW_RE = re.compile(r"\bpublishEvent\s*\(\s*new\s+([A-Za-z_]\w*)\s*\(")


_SPRING_PUB_VAR_RE = re.compile(r"\bpublishEvent\s*\(\s*([A-Za-z_]\w*)\s*\)")


_SPRING_EVENT_ANN_RE = re.compile(
    r"@(?:Transactional)?EventListener\s*(?:\(\s*([A-Za-z_]\w*)\.class)?"
)


_SPRING_FILTER_BASE_RE = re.compile(
    r"\b(?:HandlerInterceptor|AsyncHandlerInterceptor|OncePerRequestFilter|"
    r"GenericFilterBean|AbstractAuthenticationProcessingFilter)\b"
)


_SPRING_ROUTE_DECORATOR_RE = re.compile(
    r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b"
)


_JS_THEN_RE = re.compile(r"\.(?:then|catch|finally)\s*\(\s*([A-Za-z_$][\w.$]*)\s*[,)]")


_JS_TIMER_RE = re.compile(
    r"\b(?:setTimeout|setInterval|setImmediate|queueMicrotask|process\.nextTick)\s*\(\s*([A-Za-z_$][\w.$]*)\s*[,)]"
)


_JS_CALL_RE = re.compile(r"\b([A-Za-z_$][\w.$]*)\s*\(([^()\n]{1,200})\)")


_GO_STRUCT_FIELD_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s+\*?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*(?:`[^`]*`)?\s*(?://.*)?$"
)


_NEST_ROUTE_RE = re.compile(r"@(?:Get|Post|Put|Patch|Delete|All)\s*\(")


_NEST_MW_RE = re.compile(r"@(?:UseGuards|UseInterceptors|UsePipes)\s*\(([^)]+)\)")


_NEXT_APP_ROUTE_RE = re.compile(r"(?:^|/)app/api/.+/route\.[cm]?[jt]sx?$")


_NEXT_PAGES_API_RE = re.compile(r"(?:^|/)pages/api/.+\.[cm]?[jt]sx?$")


_JVM_CTOR_ASSIGN_RE = re.compile(r"\bthis\.([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;")


_CS_CLASS_RE = re.compile(
    r"\b(?:class|record|struct|interface)\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*"
    r"(?:\([^)]*\))?\s*:\s*([^{]+?)(?:\bwhere\b[^{]+)?\s*(?:\{|$|;)",
    re.S,
)


_CS_PRIMARY_CTOR_RE = re.compile(
    r"\b(?:class|record|struct)\s+[A-Za-z_]\w*(?:<[^>]*>)?\s*\(([^)]*)\)"
)


_CS_FIELD_RE = re.compile(
    r"\b(?:private|protected|public|internal)\s+(?:readonly\s+)?(?:static\s+)?"
    r"([A-Za-z_][\w.]*)(?:<[^>]*>)?\??\s+([A-Za-z_]\w*)\s*[;=]"
)


_CS_CTOR_ASSIGN_RE = re.compile(r"\b(?:this\.)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*(?:;|\?\?)")


_CS_CTRL_ATTR_RE = re.compile(r"\[(?:ApiController|Route)\b")


_CS_ROUTE_ATTR_RE = re.compile(r"\[(?:ApiController|Route|Http(?:Get|Post|Put|Delete|Patch))\b")


_CS_NAMESPACE_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][\w.]*)", re.M)


_CS_ATTR_STRIP_RE = re.compile(
    r"\[[A-Za-z_]\w*(?:\s*\([^)]*\))?(?:\s*,\s*[A-Za-z_]\w*(?:\s*\([^)]*\))?)*\]"
)


_CS_SKIP_BASES = frozenset({"ControllerBase", "Controller", "IDisposable", "Object"})


_CS_HTTP_GETASYNC_RE = re.compile(r"\.\s*GetAsync\s*\(")


_CS_DESERIALIZE_RE = re.compile(r"\.\s*Deserialize\s*\(")


_CS_SAFE_HTML_LINE_RE = re.compile(r"\b(?:HtmlEncoder|HttpUtility\.HtmlEncode)\b")


_CS_NON_NULL_XMLRESOLVER_RE = re.compile(r"\bXmlResolver\s*=\s*(?!null\b)\S")


_JVM_ASYNC_METHOD_REF_RE = re.compile(
    r"\b(?:CompletableFuture\.(?:supplyAsync|runAsync)|[A-Za-z_]\w*\.(?:submit|execute))\s*\(\s*([A-Za-z_]\w*)::([A-Za-z_]\w*)"
)


_LARAVEL_ROUTE_RE = re.compile(r"\bRoute::(?:get|post|put|patch|delete|any|match)\s*\(([^;]+)")


_LARAVEL_MW_RE = re.compile(r"->middleware\s*\(([^)]+)\)")


_PHP_WEB_SOURCE_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b"
    r"|\$request->(?:input|query|get)\s*\("
    r"|\binput\s*\()"
)


_PHP_CMD_SINK_RE = re.compile(r"\b(?:shell_exec|exec|system|passthru|proc_open|pcntl_exec)\s*\(")


_PHP_SQL_SINK_RE = re.compile(
    r"\b(?:DB|Db)::(?:select|raw|statement|unprepared)\s*\(|->whereRaw\s*\(|\bPDO::query\s*\("
)


_PHP_INCLUDE_SINK_RE = re.compile(
    r"\b(?:include|require|include_once|require_once)\b(?:\s*\(|\s+)[^;\n]*\$"
)


_RUST_ROUTE_ATTR_RE = re.compile(
    r"#\[\s*(?:(?:actix_web|rocket)::)?(?:get|post|put|patch|delete|head|options|route)\s*\(",
    re.I,
)


_AXUM_ROUTE_CALL_RE = re.compile(r"\.route\s*\(")


_AXUM_VERB_HANDLER_RE = re.compile(
    r"\b(?:(?:axum::routing::)?(?:get|post|put|patch|delete|head|options|any))\s*\(\s*([A-Za-z_][\w:]*)\s*\)"
)


_RUST_CMD_CALL_RE = re.compile(r"\bCommand::new\s*\(\s*([^)]*)\)")


_RUST_SHELL_BINS_RE = re.compile(
    r"""^["'](?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?)["']$"""
)


_RUST_SQL_SINK_RE = re.compile(r"\bdiesel::sql_query\s*\(")


_RUST_SSRF_DIRECT_RE = re.compile(r"\breqwest::(?:blocking::)?get\s*\(")


_RUST_CLIENT_GET_RE = re.compile(r"\b([A-Za-z_][\w:()]*)\s*\.\s*get\s*\(\s*([^)]*)\)")


_RUST_NON_HTTP_GET_RECVS = frozenset(
    {"map", "headers", "params", "query", "cache", "env", "args", "state", "form", "data", "config"}
)


_RUST_FS_SINK_RE = re.compile(
    r"\b(?:std::)?fs::(?:read|read_to_string|write|File::open)\s*\(|\bFile::open\s*\("
)


_RUST_UNSAFE_MEM_RE = re.compile(
    r"\b(?:std::mem::)?transmute\s*\(|\b(?:std::slice::)?from_raw_parts(?:_mut)?\s*\("
)


_RUST_RAW_PTR_DEREF_RE = re.compile(r"(?<![A-Za-z0-9_&*])\*[A-Za-z_]\w*\b")


_RUST_RAW_PTR_TYPE_RE = re.compile(r":\s*\*(?:const|mut)\b|\bas\s*\*(?:const|mut)\b")


_SKIP_JS_CB_CALLEES = frozenset(
    {
        "then",
        "catch",
        "finally",
        "setTimeout",
        "setInterval",
        "setImmediate",
        "queueMicrotask",
        "nextTick",
        "use",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "all",
        "on",
        "subscribe",
        "addEventListener",
        "if",
        "for",
        "while",
        "switch",
        "return",
        "new",
        "typeof",
        "await",
        "require",
    }
)


def _strip_generics(name: str) -> str:
    cleaned = re.sub(r"<[^>]*>", "", name).strip()
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned).strip()
    cleaned = cleaned.split("(", 1)[0].strip()
    return cleaned.rsplit(".", 1)[-1].strip()


def _normalize_rel(raw: str | None) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    return posixpath.normpath(text).lstrip("./") if text else ""


def _parse_py_bases(arg_text: str) -> list[str]:
    bases: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in arg_text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            part = "".join(buf).strip()
            buf = []
            if part and "=" not in part:
                name = _strip_generics(part)
                if name and name not in {"object", "ABC", "Protocol", "Generic"}:
                    bases.append(name)
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail and "=" not in tail:
        name = _strip_generics(tail)
        if name and name not in {"object", "ABC", "Protocol", "Generic"}:
            bases.append(name)
    return bases


def _split_type_list(text: str | None) -> list[str]:
    if not text:
        return []
    out: list[str] = []
    for part in text.split(","):
        name = _strip_generics(part)
        if (
            name
            and name not in {"Object", "Any", "Serializable"}
            and re.match(r"^[A-Za-z_$]", name)
        ):
            out.append(name)
    return out


@dataclass(slots=True)
class SupergraphEdge:
    src_id: str
    dst_id: str
    edge_kind: EdgeKind
    line: int
    confidence: float = 1.0
    detail: str = ""


@dataclass(slots=True)
class TracedCallChain:
    chain_id: str
    entrypoint_id: str
    entrypoint_label: str
    entrypoint_file: str
    sink_id: str
    sink_label: str
    sink_file: str
    sink_line: int
    hops: list[dict[str, Any]]
    files: list[str]
    edge_kinds: list[str]
    guards_along_chain: list[dict[str, Any]]
    hop_count: int
    cwe_id: str | None = None
    pattern_id: str | None = None
    severity: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "entrypoint_id": self.entrypoint_id,
            "entrypoint_label": self.entrypoint_label,
            "entrypoint_file": self.entrypoint_file,
            "sink_id": self.sink_id,
            "sink_label": self.sink_label,
            "sink_file": self.sink_file,
            "sink_line": self.sink_line,
            "hops": list(self.hops),
            "files": list(self.files),
            "edge_kinds": list(self.edge_kinds),
            "guards_along_chain": list(self.guards_along_chain),
            "hop_count": self.hop_count,
            "cwe_id": self.cwe_id,
            "pattern_id": self.pattern_id,
            "severity": self.severity,
        }


@dataclass(slots=True)
class CompositionalSummaryRecord:
    symbol_key: str
    file_path: str
    line_start: int
    line_end: int
    signature: str
    content_sha256: str
    callee_summary_sha256: str
    tainted_params_to_sink: list[str] = field(default_factory=list)
    tainted_params_to_return: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)
    auth_checks: list[str] = field(default_factory=list)
    sinks_reached: list[str] = field(default_factory=list)
    tier: str = "ast"
    is_ambiguous_bridge: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol_key": self.symbol_key,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "signature": self.signature,
            "content_sha256": self.content_sha256,
            "callee_summary_sha256": self.callee_summary_sha256,
            "tainted_params_to_sink": list(self.tainted_params_to_sink),
            "tainted_params_to_return": list(self.tainted_params_to_return),
            "sanitizers": list(self.sanitizers),
            "auth_checks": list(self.auth_checks),
            "sinks_reached": list(self.sinks_reached),
            "tier": self.tier,
            "is_ambiguous_bridge": self.is_ambiguous_bridge,
        }

    def to_blackboard_summary(self, author_agent_id: str = "phase0-callchain") -> FunctionSummary:
        parts: list[str] = []
        if self.tainted_params_to_sink:
            parts.append(f"params->sink: {', '.join(self.tainted_params_to_sink)}")
        if self.tainted_params_to_return:
            parts.append(f"params->return: {', '.join(self.tainted_params_to_return)}")
        if not parts:
            parts.append("no direct param taint detected")
        return FunctionSummary(
            symbol_key=self.symbol_key,
            file_path=self.file_path,
            signature=self.signature or self.symbol_key,
            taint_propagation="; ".join(parts)[:300],
            sanitizes=list(self.sanitizers)[:10],
            sinks_reached=list(self.sinks_reached)[:10],
            auth_checks=list(self.auth_checks)[:10],
            author_agent_id=author_agent_id,
        )


@dataclass(slots=True)
class _SymbolNode:
    symbol_id: str
    file_path: str
    name: str
    qualified_name: str
    kind: str
    parent_name: str | None
    signature: str
    line_start: int
    line_end: int
    decorators: list[str]
    language: str
    family: str
    is_declaration: bool
    is_entrypoint: bool


def _extract_balanced_call_args(text: str, open_paren_idx: int) -> str:
    depth = 0
    buf: list[str] = []
    for ch in text[open_paren_idx:]:
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        if depth >= 1:
            buf.append(ch)
    return "".join(buf)


def _strip_rust_path(name: str) -> str:
    cleaned = re.sub(r"<[^>]*>", "", name).strip()
    return cleaned.rsplit("::", 1)[-1].strip()


def _strip_php_type(name: str) -> str:
    cleaned = name.strip().lstrip("?")
    return cleaned.rsplit("\\", 1)[-1].strip()


def _strip_rust_type(raw: str) -> str:
    text = raw.strip()
    text = re.sub(r"^(?:&\s*(?:'[A-Za-z_]\w*\s+)?(?:mut\s+)?)+", "", text)
    text = re.sub(r"^(?:dyn|impl)\s+", "", text)
    while m := re.match(
        r"^(?:(?:std|alloc|core)::)?(?:[A-Za-z_]\w*::)*"
        r"(?:Box|Arc|Rc|RefCell|Mutex|RwLock|Option|Result)\s*<(.+)>$",
        text,
    ):
        inner = m.group(1).split(",", 1)[0].strip()
        text = re.sub(r"^(?:&\s*(?:'[A-Za-z_]\w*\s+)?(?:mut\s+)?)+", "", inner)
        text = re.sub(r"^(?:dyn|impl)\s+", "", text)
    text = text.split("+", 1)[0].strip()
    return _strip_rust_path(text)


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_param_names(signature: str, language: str) -> list[str]:
    if language == "go":
        match = re.search(r"func\s*\([^)]*\)\s*[A-Za-z_]\w*\s*\(([^)]*)\)", signature)
        if not match:
            match = re.search(r"func\s+[A-Za-z_]\w*\s*\(([^)]*)\)", signature)
    else:
        cleaned = re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", signature)
        if language == "csharp":
            cleaned = _CS_ATTR_STRIP_RE.sub("", cleaned)
        match = re.search(r"\((.*)\)", cleaned, re.S)
    if not match:
        return []
    params: list[str] = []
    raw_items = (
        _split_top_level_commas(match.group(1)) if language == "rust" else match.group(1).split(",")
    )
    for raw in raw_items:
        token = raw.strip()
        if not token or token in {"*", "/", "void", "..."}:
            continue
        if "=" in token:
            token = token.split("=", 1)[0].strip()
        token = re.sub(r"\[[^\]]*\]$", "", token).strip()
        if language == "go":
            parts = token.split()
            name = parts[0] if parts else ""
        elif language == "rust":
            lhs = re.split(r"(?<!:):(?!:)", token, maxsplit=1)[0].strip()
            ext_m = re.match(
                r"^(?:[A-Za-z_]\w*::)*(?:Query|Path|Json|Form)\s*\((.*)\)\s*$",
                lhs,
                re.S,
            )
            if ext_m:
                inner = ext_m.group(1).strip()
                if inner.startswith("(") and inner.endswith(")"):
                    inner = inner[1:-1]
                for sub in _split_top_level_commas(inner):
                    ident = sub.strip().removeprefix("mut ").strip()
                    if re.match(r"^[A-Za-z_]\w*$", ident):
                        params.append(ident)
                continue
            lhs_parts = lhs.lstrip("*&").split()
            name = lhs_parts[-1] if lhs_parts else ""
        else:
            name = token.split(":", 1)[0].strip()
            name_parts = name.lstrip("*&").split()
            name = name_parts[-1] if name_parts else ""
        name = name.lstrip("*&").strip()
        if name in {"self", "cls", "this", "void"}:
            continue
        if re.match(r"^[A-Za-z_$][\w$]*$", name):
            params.append(name)
    return params


def _extract_guards_from_lines(
    file_path: str, symbol: str, lines: list[str], start: int, end: int
) -> list[dict[str, Any]]:
    guards: list[dict[str, Any]] = []
    lo = max(1, start)
    hi = min(len(lines), end)
    for line_no in range(lo, hi + 1):
        text = lines[line_no - 1]
        if _AUTH_GUARD_RE.search(text):
            guards.append(
                {
                    "file_path": file_path,
                    "line": line_no,
                    "symbol": symbol,
                    "kind": "auth_check",
                    "detail": text.strip()[:160],
                }
            )
        elif _SANITIZER_RE.search(text):
            guards.append(
                {
                    "file_path": file_path,
                    "line": line_no,
                    "symbol": symbol,
                    "kind": "sanitizer",
                    "detail": text.strip()[:160],
                }
            )
    return guards


class _CallSupergraphHostMixin:
    """Typing-only host contract satisfied by ``CallSupergraph``."""

    if TYPE_CHECKING:
        repo_root: Path
        symbols: dict[str, _SymbolNode]
        by_file: dict[str, list[str]]
        by_name: dict[str, list[str]]
        classes_by_name: dict[str, list[str]]
        methods_by_class: dict[str, dict[str, list[str]]]
        class_impls: dict[str, list[str]]
        imports_by_file: dict[str, list[tuple[str | None, str | None, str | None, str | None]]]
        out_edges: dict[str, list[SupergraphEdge]]
        in_edges: dict[str, list[SupergraphEdge]]
        _edge_keys: set[tuple[str, str, str]]
        _file_lines: dict[str, list[str]]
        _di_field_types: dict[tuple[str, str], list[str]]
        _route_middleware: dict[str, list[str]]
        _bridge_guards: dict[str, list[dict[str, Any]]]
        _bridge_metadata: dict[str, list[dict[str, Any]]]
        _max_impls_per_interface: int
        _c_fnptr_targets: dict[str, list[str]]
        _c_fnptr_var_targets: dict[tuple[str, str], list[str]]
        _cs_namespaces: dict[str, str]

        def _add_edge(self, edge: SupergraphEdge) -> bool: ...

        def add_bridge_edge(
            self,
            src_id: str,
            dst_id: str,
            edge_kind: EdgeKind,
            line: int,
            *,
            confidence: float = 0.85,
            detail: str = "",
            evidence: str = "",
            approximate: bool = False,
            upgrade_direct: bool = False,
            record_middleware: bool | None = None,
        ) -> bool: ...

        def add_bridge_guard(
            self,
            symbol_id: str,
            *,
            kind: str,
            file_path: str,
            line: int,
            symbol: str = "",
            detail: str = "",
        ) -> None: ...

        def _upgrade_or_add_edge(
            self,
            src_id: str,
            dst_id: str,
            edge_kind: EdgeKind,
            line: int,
            confidence: float = 0.88,
            detail: str = "",
        ) -> bool: ...

        def _read_lines(self, rel_path: str) -> list[str]: ...

        def _symbol_source(
            self, node: _SymbolNode, *, max_lines: int | None = None
        ) -> tuple[str, int, int]: ...

        def _enclosing_symbol(self, file_path: str, line: int) -> _SymbolNode | None: ...
