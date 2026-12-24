"""Deterministic multi-hop call supergraph, compositional summaries, and packets.

Augments CodeIndex's SQLite symbol/edge tables (strictly read-only) with:
- 1:N CHA inheritance / interface implementation edges (Python ABC/bases,
  TS/JS extends/implements, Java/Kotlin extends/implements, Go struct method-set matching)
- Field / constructor / DI bindings (self.x / this.x / Depends / @Autowired)
- Middleware edges (FastAPI Depends/Security, Express router.use/route args)
- Literal event bus topic pairing (emit/publish/dispatch <-> on/subscribe/addEventListener)
- Controlled ambiguous-candidate edges (2..4 matching definitions in imported/local modules)
"""

from __future__ import annotations

import ast
import hashlib
import heapq
import posixpath
import re
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .blackboard.models import FunctionSummary
from .intelligence._detection import TEST_PATH
from .intelligence._resolution import family
from .taint_flow_multilang import analyze_function_taint

EdgeKind = Literal[
    "direct",
    "polymorphic_impl",
    "di_binding",
    "middleware",
    "event_topic",
    "async_task",
    "callback",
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
    "event_topic": 1.25,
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
            r"XStream\.fromXML|fromXML|Yaml\s*\(|JSON\.parseObject|HessianInput|readClassAndObject)\s*\("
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
        re.compile(r"\b(?:execute|executemany|raw|execQuery|query|mysqli_query|mysql_query)\s*\("),
    ),
    (
        "ssrf",
        re.compile(
            r"\b(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|put|request)|"
            r"urllib\.request\.urlopen|fetch|axios\.(?:get|post|put|request)|"
            r"undici\.request|http\.(?:Get|Post|NewRequest|NewRequestWithContext)|"
            r"WebClient|RestTemplate|URL\.openConnection|curl_exec)\s*\("
        ),
    ),
    (
        "path_io",
        re.compile(
            r"\b(?:open|read_text|write_text|send_file|sendFile|os\.remove|unlink|"
            r"file_get_contents|file_put_contents|move_uploaded_file|fopen|readfile|"
            r"Files\.(?:readAllBytes|readString|readAllLines|newInputStream|newOutputStream|"
            r"newBufferedReader|newBufferedWriter|write|writeString|copy|move|delete|deleteIfExists)|"
            r"FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|"
            r"FileCopyUtils\.copy|"
            r"FileUtils\.(?:writeBytes|deleteFile|readFileToByteArray|readFileToString|"
            r"writeByteArrayToFile|writeStringToFile|copyFile|forceDelete)|"
            r"FileSystemResource|PathResource|ResourceUtils\.getFile|"
            r"os\.(?:Open|OpenFile|ReadFile|WriteFile|Create))\s*\("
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
    "path_io": ("CWE-22", "high"),
}

_SAFE_SINK_LINE_RE = re.compile(
    r"(?:shell\s*=\s*False|SafeLoader|SafeConstructor|SimpleEvaluationContext|"
    r"allowed_classes['\"]?\s*=>\s*false|ObjectInputFilter)",
    re.I,
)
_SAFE_SQL_LINE_RE = re.compile(
    r"""\b(?:execute|executemany|query|Query|Exec|QueryRow|QueryContext|ExecContext)\s*\(\s*['"][^'"{}]*['"]\s*(?:,|\))"""
)
_JINJA_IMPORT_RE = re.compile(r"\b(?:from\s+jinja2\b|import\s+jinja2\b)")
_JINJA_BARE_TEMPLATE_RE = re.compile(r"\bTemplate\s*\(")

_AUTH_GUARD_RE = re.compile(
    r"(?:require_auth|require_role|require_admin|verify_token|check_permission|"
    r"has_permission|is_authenticated|authorize|login_required|permission_required|"
    r"current_user|rbac|authz|HTTPException\s*\([^)]*(?:401|403)|"
    r"status_code\s*=\s*(?:401|403)|PermissionError|Unauthorized|Forbidden)",
    re.I,
)

_SANITIZER_RE = re.compile(
    r"(?:shell\s*=\s*False|shlex\.(?:quote|split)|os\.path\.realpath|commonpath|"
    r"html\.escape|markupsafe\.escape|escapeHtml|parameterized|PreparedStatement|"
    r"allowlist|whitelist|isinstance\s*\(|re\.fullmatch|json\.loads|"
    r"SimpleEvaluationContext|SafeConstructor|SafeLoader|"
    r"allowed_classes['\"]?\s*=>\s*false|ObjectInputFilter)",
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
    r"\b(?:class|interface|object)\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*"
    r"(?:(?:extends\s+([^{:]+?))?(?:\s+implements\s+([^{:]+))?|:\s*([^{]+))?\s*(?:\{|$)"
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
    r"\b(?:class|struct)\s+([A-Za-z_]\w*)(?:\s+final)?\s*:\s*([^{;]+?)\s*(?:\{|$)"
)
_C_HEADER_EXTS = frozenset({".h", ".hh", ".hpp", ".hxx"})
_C_FNPTR_INIT_RE = re.compile(r"\.([A-Za-z_]\w*)\s*=\s*&?([A-Za-z_]\w*)")
_C_FNPTR_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)(?:\.|->)([A-Za-z_]\w*)\s*=\s*&?([A-Za-z_]\w*)\s*;"
)

_PY_CELERY_CALL_RE = re.compile(r"\b([A-Za-z_][\w.]*)\.(?:delay|apply_async)\s*\(")
_DJANGO_MW_BLOCK_RE = re.compile(
    r"\bMIDDLEWARE\s*=\s*(?:\[([^\]]*)\]|\(([^)]*)\))",
    re.S,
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
_SPRING_ASPECT_ANN_RE = re.compile(r"@Aspect\b")
_SPRING_POINTCUT_RE = re.compile(r'@Pointcut\s*\(\s*(?:value\s*=\s*)?"([^"]+)"')
_SPRING_ADVICE_RE = re.compile(
    r'@(?:Before|Around|After|AfterReturning|AfterThrowing)\s*\(\s*(?:(?:value|pointcut)\s*=\s*)?"([^"]+)"'
)
_SPRING_ANN_EXPR_RE = re.compile(r"@annotation\s*\(\s*([A-Za-z_][\w.$]*)\s*\)")
_JAVA_METHOD_ANN_RE = re.compile(r"@([A-Z][A-Za-z0-9_]*)\b")
_NON_AOP_JAVA_ANNS = frozenset(
    {
        "Override",
        "SuppressWarnings",
        "Deprecated",
        "Bean",
        "Autowired",
        "Resource",
        "Inject",
        "RequestMapping",
        "GetMapping",
        "PostMapping",
        "PutMapping",
        "DeleteMapping",
        "PatchMapping",
        "ResponseBody",
        "Transactional",
        "Pointcut",
        "Before",
        "Around",
        "After",
        "AfterReturning",
        "AfterThrowing",
    }
)
_QUARTZ_JOB_BASE_RE = re.compile(
    r"\b(?:implements|extends)\b[^{]*\b(?:Job|QuartzJobBean|InterruptableJob)\b"
)
_QUARTZ_NEW_JOB_RE = re.compile(r"\bJobBuilder\.newJob\s*\(\s*([A-Za-z_]\w*(?:\.class)?)\s*\)")
_QUARTZ_SCHEDULE_RE = re.compile(r"\b[A-Za-z_]\w*\.scheduleJob\s*\(")
_JAVA_CLASS_LITERAL_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\.class\b")
_JVM_NEW_TASK_RE = re.compile(
    r"\b(?:submit|execute|schedule|scheduleAtFixedRate|scheduleWithFixedDelay|Thread)\s*\(\s*new\s+([A-Z][A-Za-z0-9_]*)\s*\("
)
_JS_THEN_RE = re.compile(r"\.(?:then|catch|finally)\s*\(\s*([A-Za-z_$][\w.$]*)\s*[,)]")
_JS_TIMER_RE = re.compile(
    r"\b(?:setTimeout|setInterval|setImmediate|queueMicrotask|process\.nextTick)\s*\(\s*([A-Za-z_$][\w.$]*)\s*[,)]"
)
_JS_CALL_RE = re.compile(r"\b([A-Za-z_$][\w.$]*)\s*\(([^()\n]{1,200})\)")
_GO_LAUNCH_RE = re.compile(r"\bgo\s+(?:([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(")
_GIN_GROUP_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\.Group\s*\(\s*['\"][^'\"]*['\"](?:\s*,([^)]*))?\)"
)
_GIN_USE_RE = re.compile(r"\b([A-Za-z_]\w*)\.Use\s*\(([^)]+)\)")
_GIN_ROUTE_RE = re.compile(
    r"\b([A-Za-z_]\w*)\.(?:GET|POST|PUT|PATCH|DELETE|Any|Handle)\s*\(\s*['\"][^'\"]*['\"]\s*,([^)]+)\)"
)
_FASTAPI_ROUTER_DEF_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*APIRouter\s*\(")
_FASTAPI_ROUTE_DEC_RE = re.compile(
    r"@([A-Za-z_]\w*)\.(?:get|post|put|patch|delete|api_route|websocket)\s*\("
)
_GO_STRUCT_FIELD_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s+\*?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*(?:`[^`]*`)?\s*(?://.*)?$"
)
_GO_HTTP_HANDLE_RE = re.compile(
    r"\b(?:http|mux|r|router)\.(?:HandleFunc|Handle)\s*\(\s*['\"][^'\"]+['\"]\s*,\s*([A-Za-z_][\w.]*)"
)
_NEST_ROUTE_RE = re.compile(r"@(?:Get|Post|Put|Patch|Delete|All)\s*\(")
_NEST_MW_RE = re.compile(r"@(?:UseGuards|UseInterceptors|UsePipes)\s*\(([^)]+)\)")
_NEXT_APP_ROUTE_RE = re.compile(r"(?:^|/)app/api/.+/route\.[cm]?[jt]sx?$")
_NEXT_PAGES_API_RE = re.compile(r"(?:^|/)pages/api/.+\.[cm]?[jt]sx?$")
_PY_BG_TASK_RE = re.compile(r"\badd_task\s*\(\s*([A-Za-z_][\w.]*)")
_FLASK_BEFORE_REQ_RE = re.compile(r"@[A-Za-z_][\w.]*\.before_request\b")
_DJANGO_URL_RE = re.compile(
    r"\b(?:path|re_path|url)\s*\(\s*r?['\"][^'\"]*['\"]\s*,\s*([A-Za-z_][\w.]*)(?:\.as_view\s*\(\s*\))?"
)
_JVM_CTOR_ASSIGN_RE = re.compile(r"\bthis\.([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;")
_JVM_ASYNC_METHOD_REF_RE = re.compile(
    r"\b(?:CompletableFuture\.(?:supplyAsync|runAsync)|[A-Za-z_]\w*\.(?:submit|execute))\s*\(\s*([A-Za-z_]\w*)::([A-Za-z_]\w*)"
)
_LARAVEL_ROUTE_RE = re.compile(
    r"\bRoute::(?:get|post|put|patch|delete|any|match)\s*\(([^;]+)"
)
_LARAVEL_MW_RE = re.compile(r"->middleware\s*\(([^)]+)\)")
_PHP_WEB_SOURCE_RE = re.compile(r"\$_(?:GET|POST|REQUEST|FILES)\b")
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
        match = re.search(r"\(([^)]*)\)", cleaned)
    if not match:
        return []
    params: list[str] = []
    for raw in match.group(1).split(","):
        token = raw.strip()
        if not token or token in {"*", "/", "void", "..."}:
            continue
        if "=" in token:
            token = token.split("=", 1)[0].strip()
        token = re.sub(r"\[[^\]]*\]$", "", token).strip()
        if language == "go":
            parts = token.split()
            name = parts[0] if parts else ""
        else:
            name = token.split(":", 1)[0].strip()
            name = name.lstrip("*&").split()[-1] if name else ""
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


class CallSupergraph:
    """In-memory multi-hop call supergraph built from a read-only CodeIndex snapshot."""

    def __init__(self, repo_root: Path):
        self.repo_root = repo_root
        self.symbols: dict[str, _SymbolNode] = {}
        self.by_file: dict[str, list[str]] = defaultdict(list)
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.classes_by_name: dict[str, list[str]] = defaultdict(list)
        self.methods_by_class: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.class_impls: dict[str, list[str]] = defaultdict(list)
        self.imports_by_file: dict[
            str, list[tuple[str | None, str | None, str | None, str | None]]
        ] = defaultdict(list)
        self.out_edges: dict[str, list[SupergraphEdge]] = defaultdict(list)
        self.in_edges: dict[str, list[SupergraphEdge]] = defaultdict(list)
        self._edge_keys: set[tuple[str, str, str]] = set()
        self._file_lines: dict[str, list[str]] = {}
        self._di_field_types: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._route_middleware: dict[str, list[str]] = defaultdict(list)
        self._c_fnptr_targets: dict[str, list[str]] = defaultdict(list)
        self._c_fnptr_var_targets: dict[tuple[str, str], list[str]] = defaultdict(list)

    def _add_edge(self, edge: SupergraphEdge) -> bool:
        if edge.src_id == edge.dst_id:
            return False
        if edge.src_id not in self.symbols or edge.dst_id not in self.symbols:
            return False
        key = (edge.src_id, edge.dst_id, edge.edge_kind)
        if key in self._edge_keys:
            return False
        self._edge_keys.add(key)
        self.out_edges[edge.src_id].append(edge)
        self.in_edges[edge.dst_id].append(edge)
        return True

    def _upgrade_or_add_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: EdgeKind,
        line: int,
        confidence: float = 0.88,
        detail: str = "",
    ) -> bool:
        if src_id == dst_id or src_id not in self.symbols or dst_id not in self.symbols:
            return False
        upgraded = False
        for edge in self.out_edges.get(src_id, ()):
            if edge.dst_id == dst_id and edge.edge_kind == "direct":
                edge.edge_kind = edge_kind
                if detail:
                    edge.detail = detail
                edge.confidence = max(edge.confidence, confidence)
                upgraded = True
        if upgraded:
            for edge in self.in_edges.get(dst_id, ()):
                if edge.src_id == src_id and edge.edge_kind == "direct":
                    edge.edge_kind = edge_kind
                    if detail:
                        edge.detail = detail
                    edge.confidence = max(edge.confidence, confidence)
            self._edge_keys.add((src_id, dst_id, edge_kind))
            return True
        return self._add_edge(
            SupergraphEdge(
                src_id=src_id,
                dst_id=dst_id,
                edge_kind=edge_kind,
                line=line,
                confidence=confidence,
                detail=detail,
            )
        )

    def _read_lines(self, rel_path: str) -> list[str]:
        if rel_path in self._file_lines:
            return self._file_lines[rel_path]
        target = self.repo_root / rel_path
        lines: list[str] = []
        try:
            resolved = target.resolve(strict=False)
            if resolved.is_relative_to(self.repo_root) and resolved.is_file():
                text = resolved.read_text(encoding="utf-8", errors="replace")
                lines = text.splitlines()
        except OSError:
            lines = []
        self._file_lines[rel_path] = lines
        return lines

    def _symbol_source(
        self, node: _SymbolNode, *, max_lines: int | None = None
    ) -> tuple[str, int, int]:
        lines = self._read_lines(node.file_path)
        if not lines:
            return "", node.line_start, node.line_end
        start = max(1, node.line_start)
        end = min(len(lines), max(start, node.line_end))
        if max_lines is not None and end - start + 1 > max_lines:
            end = start + max_lines - 1
        numbered = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1))
        return numbered, start, end

    def _enclosing_symbol(self, file_path: str, line: int) -> _SymbolNode | None:
        norm = _normalize_rel(file_path)
        best: _SymbolNode | None = None
        for sid in self.by_file.get(norm, ()):
            sym = self.symbols[sid]
            if sym.kind in {"class", "interface", "struct", "module"}:
                continue
            if sym.line_start <= line <= sym.line_end:
                if best is None or (sym.line_end - sym.line_start) <= (
                    best.line_end - best.line_start
                ):
                    best = sym
        if best is not None:
            return best
        for sid in self.by_file.get(norm, ()):
            sym = self.symbols[sid]
            if sym.line_start <= line <= sym.line_end:
                if best is None or (sym.line_end - sym.line_start) <= (
                    best.line_end - best.line_start
                ):
                    best = sym
        return best

    @classmethod
    def from_code_index(
        cls,
        code_index: Any,
        *,
        max_impls_per_interface: int = 8,
        max_files: int = 1500,
    ) -> CallSupergraph:
        import json

        graph = cls(Path(code_index.repo_root).resolve(strict=False))
        db = code_index._db
        own_txn = not db.in_transaction
        if own_txn:
            db.execute("BEGIN")
        try:
            file_rows = db.execute(
                """
                SELECT file_path, language, is_test FROM files
                WHERE language IS NOT NULL
                ORDER BY is_test ASC, risk_score DESC, file_path ASC
                LIMIT ?
                """,
                (max(1, max_files),),
            ).fetchall()
            file_lang: dict[str, str] = {}
            for row in file_rows:
                rel = _normalize_rel(row["file_path"])
                if not rel or row["is_test"] or TEST_PATH.search(rel):
                    continue
                file_lang[rel] = str(row["language"])
            if not file_lang:
                return graph

            # Load symbols for admitted files.
            for row in db.execute(
                """
                SELECT symbol_id, file_path, name, qualified_name, kind, parent_name,
                       signature, line_start, line_end, decorators, family,
                       is_declaration, is_entrypoint
                FROM symbols
                ORDER BY file_path, line_start
                """
            ):
                rel = _normalize_rel(row["file_path"])
                if rel not in file_lang:
                    continue
                try:
                    decorators = json.loads(row["decorators"] or "[]")
                except ValueError:
                    decorators = []
                node = _SymbolNode(
                    symbol_id=str(row["symbol_id"]),
                    file_path=rel,
                    name=str(row["name"]),
                    qualified_name=str(row["qualified_name"]),
                    kind=str(row["kind"]),
                    parent_name=str(row["parent_name"]) if row["parent_name"] else None,
                    signature=str(row["signature"] or ""),
                    line_start=int(row["line_start"] or 1),
                    line_end=int(row["line_end"] or row["line_start"] or 1),
                    decorators=decorators if isinstance(decorators, list) else [],
                    language=file_lang[rel],
                    family=str(row["family"] or family(file_lang[rel])),
                    is_declaration=bool(row["is_declaration"]),
                    is_entrypoint=bool(row["is_entrypoint"]),
                )
                graph.symbols[node.symbol_id] = node
                graph.by_file[rel].append(node.symbol_id)
                graph.by_name[node.name].append(node.symbol_id)
                if node.kind in {"class", "interface", "struct"}:
                    graph.classes_by_name[node.name].append(node.symbol_id)

            # Associate methods with owning classes/interfaces/structs (including Go receivers).
            for _rel, sids in graph.by_file.items():
                local_classes: dict[str, str] = {}
                for sid in sids:
                    sym = graph.symbols[sid]
                    if sym.kind in {"class", "interface", "struct"}:
                        local_classes[sym.name] = sid
                for sid in sids:
                    sym = graph.symbols[sid]
                    if sym.kind not in {"method", "function"}:
                        continue
                    owner_name = sym.parent_name
                    if not owner_name and sym.language == "go":
                        if m := _GO_RECV_RE.search(sym.signature):
                            owner_name = m.group(1)
                    if owner_name and owner_name in local_classes:
                        graph.methods_by_class[local_classes[owner_name]][sym.name].append(sid)

            # Load imports.
            for row in db.execute(
                """
                SELECT file_path, imported_module, imported_name, alias, resolved_file_path
                FROM imports
                """
            ):
                rel = _normalize_rel(row["file_path"])
                if rel in file_lang:
                    resolved = (
                        _normalize_rel(row["resolved_file_path"])
                        if row["resolved_file_path"]
                        else None
                    )
                    graph.imports_by_file[rel].append(
                        (
                            row["imported_module"],
                            row["imported_name"],
                            row["alias"],
                            resolved,
                        )
                    )

            # Load call edges (direct + unresolved list for DI / ambiguous augmentation).
            unresolved_edges: list[tuple[str, str, str, str | None, int]] = []
            resolved_qualified_edges: list[tuple[str, str, str, str, int]] = []
            for row in db.execute(
                """
                SELECT caller_symbol_id, caller_file, callee_name, callee_qualifier,
                       resolved_callee_id, resolved_callee_file, line, confidence
                FROM call_edges
                """
            ):
                caller_id = str(row["caller_symbol_id"])
                caller_file = _normalize_rel(row["caller_file"])
                if caller_id not in graph.symbols or caller_file not in file_lang:
                    continue
                callee_name = str(row["callee_name"] or "")
                if not callee_name or callee_name in GENERIC_UTILITY_NAMES:
                    continue
                qualifier = str(row["callee_qualifier"]) if row["callee_qualifier"] else None
                line = int(row["line"] or 1)
                resolved_id = str(row["resolved_callee_id"]) if row["resolved_callee_id"] else None
                if resolved_id and resolved_id in graph.symbols:
                    graph._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=resolved_id,
                            edge_kind="direct",
                            line=line,
                            confidence=float(row["confidence"] or 0.9),
                        )
                    )
                    if qualifier and (
                        qualifier.startswith(("self.", "this.", "$this->", "this->"))
                        or ("." not in qualifier and "->" not in qualifier)
                    ):
                        resolved_qualified_edges.append(
                            (caller_id, caller_file, resolved_id, qualifier, line)
                        )
                else:
                    unresolved_edges.append((caller_id, caller_file, callee_name, qualifier, line))
        finally:
            if own_txn:
                db.rollback()

        graph._build_polymorphic_edges(max_impls_per_interface=max_impls_per_interface)
        graph._build_di_middleware_and_events(
            file_lang,
            unresolved_edges,
            max_impls_per_interface=max_impls_per_interface,
            resolved_qualified_edges=resolved_qualified_edges,
        )
        graph._build_ambiguous_edges(
            unresolved_edges, max_impls_per_interface=max_impls_per_interface
        )
        return graph

    def _build_polymorphic_edges(self, *, max_impls_per_interface: int) -> None:
        direct_subclasses: dict[str, set[str]] = defaultdict(set)
        interface_methods: dict[str, set[str]] = {}

        # 1. Explicit inheritance / implements across Python, TS/JS, Java/Kotlin.
        for cid, node in self.symbols.items():
            if node.kind not in {"class", "interface", "struct"}:
                continue
            header = node.signature
            if node.language == "go" and node.kind == "interface":
                lines = self._read_lines(node.file_path)
                req_methods: set[str] = {
                    m for m in self.methods_by_class.get(cid, {}) if m not in GENERIC_UTILITY_NAMES
                }
                for ln in range(node.line_start + 1, min(len(lines), node.line_end) + 1):
                    line_txt = lines[ln - 1].strip()
                    if line_txt.startswith(("}", "//", "/*")):
                        continue
                    if m := _GO_IFACE_METHOD_RE.match(line_txt):
                        mname = m.group(1)
                        if mname not in GENERIC_UTILITY_NAMES:
                            req_methods.add(mname)
                if req_methods:
                    interface_methods[cid] = req_methods
                continue

            base_names: list[str] = []
            if node.language == "python":
                if m := _PY_CLASS_RE.match(header):
                    base_names = _parse_py_bases(m.group(2))
            elif node.language in {"typescript", "javascript"}:
                if m := _TS_CLASS_RE.search(header):
                    base_names.extend(_split_type_list(m.group(2)))
                    base_names.extend(_split_type_list(m.group(3)))
            elif node.language in {"java", "kotlin"}:
                if m := _JVM_CLASS_RE.search(header):
                    base_names.extend(_split_type_list(m.group(2)))
                    base_names.extend(_split_type_list(m.group(3)))
                    base_names.extend(_split_type_list(m.group(4)))
            elif node.language in {"cpp", "c"}:
                if m := _CPP_CLASS_RE.search(header):
                    for part in m.group(2).split(","):
                        cleaned = re.sub(r"\b(?:public|protected|private|virtual)\b", "", part)
                        cleaned = cleaned.strip().rsplit("::", 1)[-1]
                        cleaned = _strip_generics(cleaned)
                        if cleaned and re.match(r"^[A-Za-z_]\w*$", cleaned):
                            base_names.append(cleaned)
            elif node.language == "php":
                if m := _PHP_CLASS_RE.search(header):
                    for raw_list in (m.group(2), m.group(3)):
                        if not raw_list:
                            continue
                        for part in raw_list.split(","):
                            cleaned = _strip_php_type(part)
                            if cleaned and re.match(r"^[A-Za-z_]\w*$", cleaned):
                                base_names.append(cleaned)

            if not base_names:
                continue
            imported_files = {
                res for _, _, _, res in self.imports_by_file.get(node.file_path, ()) if res
            }
            for base_name in base_names:
                candidates = self.classes_by_name.get(base_name, ())
                preferred = [
                    b
                    for b in candidates
                    if b != cid
                    and (
                        self.symbols[b].file_path == node.file_path
                        or self.symbols[b].file_path in imported_files
                    )
                ]
                chosen = preferred or [
                    b for b in candidates if b != cid and self.symbols[b].family == node.family
                ]
                for base_id in chosen[:max_impls_per_interface]:
                    direct_subclasses[base_id].add(cid)

        # 2. Go structural interface satisfaction (method-set superset).
        if interface_methods:
            go_structs = [
                sid
                for sid, sym in self.symbols.items()
                if sym.language == "go" and sym.kind == "struct"
            ]
            struct_method_sets = {
                sid: {
                    name
                    for name in self.methods_by_class.get(sid, {})
                    if name not in GENERIC_UTILITY_NAMES
                }
                for sid in go_structs
            }
            for iface_id, req in interface_methods.items():
                matched = 0
                for struct_id in go_structs:
                    if struct_id == iface_id:
                        continue
                    if req.issubset(struct_method_sets[struct_id]):
                        direct_subclasses[iface_id].add(struct_id)
                        matched += 1
                        if matched >= max_impls_per_interface:
                            break

        # 2b. Rust `impl Trait for Struct`.
        for rel, sids in self.by_file.items():
            if not rel.endswith(".rs") or not sids:
                continue
            lines = self._read_lines(rel)
            if not lines:
                continue
            imported_files = {res for _, _, _, res in self.imports_by_file.get(rel, ()) if res}
            for m in _RUST_IMPL_TRAIT_RE.finditer("\n".join(lines)):
                trait_name = _strip_rust_path(m.group(1))
                struct_name = _strip_rust_path(m.group(2))
                if not trait_name or not struct_name:
                    continue
                trait_cands = [
                    cid
                    for cid in self.classes_by_name.get(trait_name, ())
                    if self.symbols[cid].language == "rust"
                ]
                pref_traits = [
                    cid
                    for cid in trait_cands
                    if self.symbols[cid].file_path == rel
                    or self.symbols[cid].file_path in imported_files
                ]
                struct_cands = [
                    cid
                    for cid in self.classes_by_name.get(struct_name, ())
                    if self.symbols[cid].language == "rust"
                ]
                pref_structs = [
                    cid
                    for cid in struct_cands
                    if self.symbols[cid].file_path == rel
                    or self.symbols[cid].file_path in imported_files
                ]
                for tid in (pref_traits or trait_cands)[:max_impls_per_interface]:
                    for sid in (pref_structs or struct_cands)[:max_impls_per_interface]:
                        if tid != sid:
                            direct_subclasses[tid].add(sid)

        # 3. Transitive closure + base.method -> concrete_impl.method edges.
        for base_id in list(direct_subclasses):
            visited: list[str] = []
            seen = {base_id}
            queue = deque(sorted(direct_subclasses[base_id]))
            while queue and len(visited) < max_impls_per_interface:
                sub_id = queue.popleft()
                if sub_id in seen:
                    continue
                seen.add(sub_id)
                visited.append(sub_id)
                for nested in sorted(direct_subclasses.get(sub_id, ())):
                    if nested not in seen:
                        queue.append(nested)
            self.class_impls[base_id] = visited
            base_node = self.symbols[base_id]
            base_methods = self.methods_by_class.get(base_id, {})
            for mname, base_mids in base_methods.items():
                if mname in GENERIC_UTILITY_NAMES:
                    continue
                for base_mid in base_mids:
                    added = 0
                    for sub_id in visited:
                        if added >= max_impls_per_interface:
                            break
                        sub_node = self.symbols[sub_id]
                        for sub_mid in self.methods_by_class.get(sub_id, {}).get(mname, ()):
                            sub_method = self.symbols[sub_mid]
                            if sub_method.is_declaration:
                                continue
                            if self._add_edge(
                                SupergraphEdge(
                                    src_id=base_mid,
                                    dst_id=sub_mid,
                                    edge_kind="polymorphic_impl",
                                    line=sub_method.line_start,
                                    confidence=0.85,
                                    detail=f"{base_node.name}.{mname} -> {sub_node.name}.{mname}",
                                )
                            ):
                                added += 1
                                if added >= max_impls_per_interface:
                                    break

        # 4. C/C++ header-to-source declaration -> definition binding & function-pointer bindings.
        include_users: dict[str, set[str]] = defaultdict(set)
        for src_file, imps in self.imports_by_file.items():
            for _, _, _, res in imps:
                if res and posixpath.splitext(res)[1].lower() in _C_HEADER_EXTS:
                    include_users[res].add(src_file)

        c_defs_by_key: dict[tuple[str, str], list[str]] = defaultdict(list)
        c_fn_names: dict[str, list[str]] = defaultdict(list)
        for sid, sym in self.symbols.items():
            if sym.family != "native" or sym.kind not in {"function", "method"}:
                continue
            if not sym.is_declaration:
                c_defs_by_key[(sym.name, sym.parent_name or "")].append(sid)
                if sym.name not in GENERIC_UTILITY_NAMES:
                    c_fn_names[sym.name].append(sid)

        for sid, sym in self.symbols.items():
            if (
                sym.family != "native"
                or not sym.is_declaration
                or sym.kind not in {"function", "method"}
            ):
                continue
            ext = posixpath.splitext(sym.file_path)[1].lower()
            if ext not in _C_HEADER_EXTS:
                continue
            header_stem = posixpath.splitext(sym.file_path)[0]
            users = include_users.get(sym.file_path, set())
            added = 0
            for def_id in c_defs_by_key.get((sym.name, sym.parent_name or ""), ()):
                def_node = self.symbols[def_id]
                if def_node.file_path == sym.file_path:
                    continue
                if posixpath.splitext(def_node.file_path)[0] == header_stem or (
                    def_node.file_path in users
                ):
                    if self._add_edge(
                        SupergraphEdge(
                            src_id=sid,
                            dst_id=def_id,
                            edge_kind="polymorphic_impl",
                            line=def_node.line_start,
                            confidence=0.92,
                            detail=f"header_impl:{sym.file_path}->{def_node.file_path}",
                        )
                    ):
                        added += 1
                        if added >= max_impls_per_interface:
                            break

        if c_fn_names:
            for rel, sids in self.by_file.items():
                if not sids or self.symbols[sids[0]].family != "native":
                    continue
                lines = self._read_lines(rel)
                if not lines:
                    continue
                source = "\n".join(lines)
                for m in _C_FNPTR_ASSIGN_RE.finditer(source):
                    var_name, field_name, fn_name = m.groups()
                    if field_name in GENERIC_UTILITY_NAMES or fn_name not in c_fn_names:
                        continue
                    for target_id in c_fn_names[fn_name][:4]:
                        if target_id not in self._c_fnptr_var_targets[(var_name, field_name)]:
                            self._c_fnptr_var_targets[(var_name, field_name)].append(target_id)
                        if target_id not in self._c_fnptr_targets[field_name]:
                            self._c_fnptr_targets[field_name].append(target_id)
                for m in _C_FNPTR_INIT_RE.finditer(source):
                    field_name, fn_name = m.groups()
                    if field_name in GENERIC_UTILITY_NAMES or fn_name not in c_fn_names:
                        continue
                    for target_id in c_fn_names[fn_name][:4]:
                        if target_id not in self._c_fnptr_targets[field_name]:
                            self._c_fnptr_targets[field_name].append(target_id)

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]:
        clean = _strip_generics(type_name)
        candidates = self.classes_by_name.get(clean, ())
        if not candidates:
            return []
        imported_files = {res for _, _, _, res in self.imports_by_file.get(file_path, ()) if res}
        preferred = [
            cid
            for cid in candidates
            if self.symbols[cid].file_path == file_path
            or self.symbols[cid].file_path in imported_files
        ]
        if preferred:
            return preferred[:4]
        return [cid for cid in candidates if self.symbols[cid].family == lang_family][:4]

    def _link_member_call(
        self,
        caller_id: str,
        caller_file: str,
        callee_name: str,
        type_names: list[str],
        line: int,
        lang_family: str,
        max_impls_per_interface: int,
    ) -> bool:
        linked = False
        for tname in type_names:
            for cid in self._resolve_type_ids(caller_file, tname, lang_family):
                # Direct method on the declared type (interface/base or concrete).
                mids = self.methods_by_class.get(cid, {}).get(callee_name, ())
                if mids:
                    for mid in mids[:max_impls_per_interface]:
                        if self._add_edge(
                            SupergraphEdge(
                                src_id=caller_id,
                                dst_id=mid,
                                edge_kind="di_binding",
                                line=line,
                                confidence=0.88,
                                detail=f"{self.symbols[cid].name}.{callee_name}",
                            )
                        ):
                            linked = True
                    continue
                # Method defined only on a concrete subclass implementing the declared base.
                for sub_id in self.class_impls.get(cid, ())[:max_impls_per_interface]:
                    for sub_mid in self.methods_by_class.get(sub_id, {}).get(callee_name, ()):
                        if self._add_edge(
                            SupergraphEdge(
                                src_id=caller_id,
                                dst_id=sub_mid,
                                edge_kind="di_binding",
                                line=line,
                                confidence=0.75,
                                detail=f"{self.symbols[sub_id].name}.{callee_name}",
                            )
                        ):
                            linked = True
        return linked

    def _build_di_middleware_and_events(
        self,
        file_lang: dict[str, str],
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
        resolved_qualified_edges: list[tuple[str, str, str, str, int]] = (),
    ) -> None:
        emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
        listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
        spring_emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
        spring_listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
        spring_async_ids: set[str] = set()
        spring_filter_mids: list[str] = []
        spring_aspect_advices: dict[str, list[tuple[str, int]]] = defaultdict(list)
        jvm_annotated_methods: dict[str, list[str]] = defaultdict(list)
        quartz_job_classes: set[str] = set()
        quartz_callers: list[tuple[str, str, int, list[str]]] = []
        jvm_task_callers: list[tuple[str, str, int, str]] = []
        django_mw_targets: list[tuple[str, str]] = []
        fastapi_router_mws: dict[str, list[str]] = defaultdict(list)  # router_file -> [mw_name]
        fastapi_local_router_mws: dict[tuple[str, str], list[str]] = defaultdict(list)
        var_types: dict[tuple[str, str], list[str]] = defaultdict(
            list
        )  # (caller_symbol_id, var) -> types
        mw_by_file: dict[str, list[str]] = defaultdict(list)

        def record_field(scope_key: str, field_name: str, type_name: str) -> None:
            clean = _strip_generics(type_name)
            if (
                clean
                and clean in self.classes_by_name
                and clean not in self._di_field_types[scope_key, field_name]
            ):
                self._di_field_types[scope_key, field_name].append(clean)

        def record_var(sym_id: str, var_name: str, type_name: str) -> None:
            clean = _strip_generics(type_name)
            if clean and clean in self.classes_by_name and clean not in var_types[sym_id, var_name]:
                var_types[sym_id, var_name].append(clean)

        for rel, lang in file_lang.items():
            lines = self._read_lines(rel)
            if not lines:
                continue
            source = "\n".join(lines)
            sids = self.by_file.get(rel, ())
            # Map class name -> class symbol_id for field assignments.
            local_classes = {
                self.symbols[sid].name: sid
                for sid in sids
                if self.symbols[sid].kind in {"class", "interface", "struct"}
            }

            # 1. Per-symbol param annotations, DI bindings, Depends/Security middleware.
            for sid in sids:
                sym = self.symbols[sid]
                if sym.kind in {"function", "method", "route"}:
                    if lang == "python":
                        # Function parameter type hints & Depends/Security.
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            sig_params = paren.group(1)
                            for pname, tname in _PY_PARAM_TYPE_RE.findall(sig_params):
                                record_var(sid, pname, tname)
                                if (
                                    sym.parent_name
                                    and sym.parent_name in local_classes
                                    and sym.name == "__init__"
                                ):
                                    record_field(local_classes[sym.parent_name], pname, tname)
                            for dep_target in _PY_DEPENDS_RE.findall(sig_params):
                                dep_name = dep_target.rsplit(".", 1)[-1]
                                self._link_middleware_target(sid, rel, dep_name, sym.line_start)
                        # Scan body for self.x = ..., local x = Cls(...), Depends(...) in body.
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        param_type_map: dict[str, str] = {}
                        for pname, tname in _PY_PARAM_TYPE_RE.findall(sym.signature):
                            param_type_map[pname] = _strip_generics(tname)
                        for offset, bline in enumerate(body_lines):
                            lineno = sym.line_start + offset
                            for m in _PY_SELF_ASSIGN_RE.finditer(bline):
                                fname, ann, ctor, rhs_var = m.groups()
                                inferred = (
                                    ann
                                    or ctor
                                    or (param_type_map.get(rhs_var or "") if rhs_var else None)
                                )
                                if inferred and sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, inferred)
                            if m := _PY_VAR_NEW_RE.match(bline):
                                vname, ann, ctor = m.groups()
                                if ann:
                                    record_var(sid, vname, ann)
                                if ctor:
                                    record_var(sid, vname, ctor)
                            for dep_target in _PY_DEPENDS_RE.findall(bline):
                                self._link_middleware_target(
                                    sid, rel, dep_target.rsplit(".", 1)[-1], lineno
                                )
                    elif lang in {"typescript", "javascript"}:
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            sig_params = paren.group(1)
                            for pname, tname in _TS_FIELD_RE.findall(sig_params):
                                if sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], pname, tname)
                                record_var(sid, pname, tname)
                            for pname, tname in _PY_PARAM_TYPE_RE.findall(sig_params):
                                record_var(sid, pname, tname)
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        for bline in body_lines:
                            for fname, ctor in _TS_THIS_NEW_RE.findall(bline):
                                if sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, ctor)
                            for vname, ann, ctor in _TS_VAR_NEW_RE.findall(bline):
                                if ann:
                                    record_var(sid, vname, ann)
                                record_var(sid, vname, ctor)
                    elif lang in {"java", "kotlin"}:
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            for part in paren.group(1).split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    record_var(sid, toks[-1].rstrip(")"), toks[-2])
                                    if (
                                        sym.parent_name in local_classes
                                        and sym.name == sym.parent_name
                                    ):
                                        record_field(
                                            local_classes[sym.parent_name],
                                            toks[-1].rstrip(")"),
                                            toks[-2],
                                        )
                    elif lang == "go":
                        if paren := re.search(
                            r"\bfunc\s*(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\(([^)]*)\)|^\s*[A-Za-z_]\w*\s*\(([^)]*)\)",
                            sym.signature,
                        ):
                            sig_params = paren.group(1) or paren.group(2) or ""
                            for part in sig_params.split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    record_var(sid, toks[0], toks[-1].lstrip("*"))
                    elif lang == "php":
                        param_type_map = {}
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            for tname, pname in _PHP_PARAM_TYPE_RE.findall(paren.group(1)):
                                clean_t = _strip_php_type(tname)
                                param_type_map[pname] = clean_t
                                record_var(sid, pname, clean_t)
                                if sym.parent_name in local_classes and sym.name == "__construct":
                                    record_field(local_classes[sym.parent_name], pname, clean_t)
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        for bline in body_lines:
                            for fname, ctor, rhs_var in _PHP_THIS_ASSIGN_RE.findall(bline):
                                inferred = (
                                    _strip_php_type(ctor)
                                    if ctor
                                    else (param_type_map.get(rhs_var or "") if rhs_var else None)
                                )
                                if inferred and sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, inferred)
                    elif lang == "rust":
                        open_idx = sym.signature.find("(")
                        if open_idx >= 0:
                            sig_params = _extract_balanced_call_args(sym.signature, open_idx)
                            for part in _split_top_level_commas(sig_params):
                                if m := _RUST_PARAM_RE.match(part):
                                    pname, raw_t = m.groups()
                                    if pname != "self":
                                        record_var(sid, pname, _strip_rust_type(raw_t))
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        for bline in body_lines:
                            for vname, raw_t in _RUST_LET_ANN_RE.findall(bline):
                                record_var(sid, vname, _strip_rust_type(raw_t))
                            for vname, ctor in _RUST_LET_INIT_RE.findall(bline):
                                record_var(sid, vname, _strip_rust_path(ctor))

            # 2. Class-level field annotations (TS/JS, Java/Kotlin).
            if lang in {"typescript", "javascript"}:
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for fname, tname in _TS_FIELD_RE.findall(chunk):
                        record_field(cid, fname, tname)
                # Express router.use(mw) and route middleware args.
                for m in _TS_USE_MW_RE.finditer(source):
                    for raw_arg in m.group(1).split(","):
                        name = raw_arg.strip().rsplit(".", 1)[-1]
                        if (
                            re.match(r"^[A-Za-z_$][\w$]*$", name)
                            and name not in GENERIC_UTILITY_NAMES
                        ):
                            mw_by_file[rel].append(name)
                for m in _TS_ROUTE_ARGS_RE.finditer(source):
                    lineno = source.count("\n", 0, m.start()) + 1
                    args = [a.strip() for a in m.group(1).split(",") if a.strip()]
                    if not args:
                        continue
                    handler_tok = args[-1].split("(", 1)[0].strip().rsplit(".", 1)[-1]
                    route_id = (
                        self._find_preferred_symbol(rel, handler_tok)
                        if re.match(r"^[A-Za-z_$][\w$]*$", handler_tok)
                        else None
                    )
                    if route_id is not None:
                        self.symbols[route_id].is_entrypoint = True
                    else:
                        route_sym = self._enclosing_symbol(rel, lineno)
                        route_id = route_sym.symbol_id if route_sym else None
                    if route_id and len(args) >= 2:
                        for mw_arg in args[:-1]:
                            mw_name = mw_arg.split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if re.match(r"^[A-Za-z_$][\w$]*$", mw_name):
                                self._link_middleware_target(route_id, rel, mw_name, lineno)
                # NestJS @Controller / @Get|@Post|... + @UseGuards/@UseInterceptors/@UsePipes
                is_nest_app_route = bool(_NEXT_APP_ROUTE_RE.search(rel))
                is_nest_pages_api = bool(_NEXT_PAGES_API_RE.search(rel))
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    c_dec_blob = " ".join(str(d) for d in cnode.decorators)
                    c_header = "\n".join(
                        lines[max(0, cnode.line_start - 3) : min(len(lines), cnode.line_start + 1)]
                    )
                    class_mws: list[str] = []
                    for mw_match in _NEST_MW_RE.finditer(c_dec_blob + "\n" + c_header):
                        for raw_mw in mw_match.group(1).split(","):
                            tok = raw_mw.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if re.match(r"^[A-Za-z_$][\w$]*$", tok):
                                class_mws.append(tok)
                    for mlist in self.methods_by_class.get(cid, {}).values():
                        for mid in mlist:
                            msym = self.symbols[mid]
                            m_blob = (
                                " ".join(str(d) for d in msym.decorators)
                                + "\n"
                                + "\n".join(
                                    lines[max(0, msym.line_start - 3) : min(len(lines), msym.line_start)]
                                )
                            )
                            if _NEST_ROUTE_RE.search(m_blob):
                                msym.is_entrypoint = True
                                all_mws = list(class_mws)
                                for mw_match in _NEST_MW_RE.finditer(m_blob):
                                    for raw_mw in mw_match.group(1).split(","):
                                        tok = raw_mw.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                                        if re.match(r"^[A-Za-z_$][\w$]*$", tok):
                                            all_mws.append(tok)
                                for mw_name in dict.fromkeys(all_mws):
                                    self._link_middleware_target(mid, rel, mw_name, msym.line_start)
                if is_nest_app_route or is_nest_pages_api:
                    allowed_names = (
                        {"GET", "POST", "PUT", "PATCH", "DELETE"}
                        if is_nest_app_route
                        else {"handler", "default"}
                    )
                    for sid in sids:
                        sym = self.symbols[sid]
                        if sym.kind in {"function", "method"} and sym.name in allowed_names:
                            sym.is_entrypoint = True
            elif lang in {"java", "kotlin"}:
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for tname, fname in _JVM_AUTOWIRED_RE.findall(chunk):
                        record_field(cid, fname, tname)
                    for tname, fname in _JVM_FIELD_RE.findall(chunk):
                        record_field(cid, fname, tname)
                    # Constructor injection when field name differs from parameter name.
                    for ctor_id in self.methods_by_class.get(cid, {}).get(cnode.name, ()):
                        csym = self.symbols[ctor_id]
                        if paren := re.search(r"\((.*)\)", csym.signature, re.S):
                            param_types: dict[str, str] = {}
                            for part in paren.group(1).split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    param_types[toks[-1].rstrip(")")] = toks[-2]
                            body_chunk = "\n".join(
                                lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)]
                            )
                            for fname, pname in _JVM_CTOR_ASSIGN_RE.findall(body_chunk):
                                if pname in param_types:
                                    record_field(cid, fname, param_types[pname])
            elif lang == "go":
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    if cnode.kind != "struct":
                        continue
                    for bline in lines[
                        max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)
                    ]:
                        if m := _GO_STRUCT_FIELD_RE.match(bline):
                            fname, ftype = m.groups()
                            if fname not in {"type", "struct", "func"}:
                                record_field(cid, fname, ftype)
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"method", "function"}:
                        if rm := re.search(r"\(\s*([A-Za-z_]\w*)\s+\*?([A-Za-z_]\w*)\s*\)", sym.signature):
                            record_var(sid, rm.group(1), rm.group(2))
            elif lang == "php":
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for tname, fname in _PHP_PROP_RE.findall(chunk):
                        record_field(cid, fname, _strip_php_type(tname))
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"function", "method"} and not sym.is_entrypoint:
                        body_txt = "\n".join(
                            lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)]
                        )
                        if _PHP_WEB_SOURCE_RE.search(body_txt):
                            sym.is_entrypoint = True
            elif lang == "rust":
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    if cnode.kind != "struct":
                        continue
                    for bline in lines[
                        max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)
                    ]:
                        if m := _RUST_STRUCT_FIELD_RE.match(bline):
                            fname, raw_t = m.groups()
                            record_field(cid, fname, _strip_rust_type(raw_t))

            # Link file-level middleware to routes in same file.
            if mw_by_file.get(rel):
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.is_entrypoint or sym.kind == "route":
                        for mw_name in mw_by_file[rel]:
                            self._link_middleware_target(sid, rel, mw_name, sym.line_start)

            # 3. Literal event bus emit/subscribe pairs + async/callback/framework middleware.
            for lineno, line_text in enumerate(lines, 1):
                for m in _EVENT_EMIT_RE.finditer(line_text):
                    topic = m.group(1).strip()
                    caller = self._enclosing_symbol(rel, lineno)
                    if topic and caller:
                        emitters[topic].append((caller.symbol_id, lineno))
                for m in _EVENT_LISTEN_RE.finditer(line_text):
                    topic = m.group(1).strip()
                    cb = m.group(2)
                    if not topic:
                        continue
                    target_sid = None
                    if cb:
                        cb_name = cb.rsplit(".", 1)[-1]
                        target_sid = self._find_preferred_symbol(rel, cb_name)
                    if target_sid is None:
                        encl = self._enclosing_symbol(rel, lineno)
                        target_sid = encl.symbol_id if encl else None
                    if target_sid:
                        listeners[topic].append((target_sid, lineno))

                # 3a. Python Celery task dispatch (.delay / .apply_async) & FastAPI BackgroundTasks
                if lang == "python":
                    for m in _PY_CELERY_CALL_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is None:
                            continue
                        task_name = m.group(1).rsplit(".", 1)[-1]
                        if task_name in GENERIC_UTILITY_NAMES:
                            continue
                        dst_id = self._find_preferred_symbol(rel, task_name)
                        if dst_id and dst_id != caller.symbol_id:
                            self._upgrade_or_add_edge(
                                caller.symbol_id,
                                dst_id,
                                "async_task",
                                lineno,
                                confidence=0.88,
                                detail=f"celery_task:{task_name}",
                            )
                    for m in _PY_BG_TASK_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is None:
                            continue
                        task_name = m.group(1).rsplit(".", 1)[-1]
                        if task_name in GENERIC_UTILITY_NAMES:
                            continue
                        dst_id = self._find_preferred_symbol(rel, task_name)
                        if dst_id and dst_id != caller.symbol_id:
                            self._upgrade_or_add_edge(
                                caller.symbol_id,
                                dst_id,
                                "async_task",
                                lineno,
                                confidence=0.87,
                                detail=f"bg_task:{task_name}",
                            )

                # 3b. JS/TS promises, timers, and callback identifiers passed to helpers
                elif lang in {"javascript", "typescript"}:
                    caller = self._enclosing_symbol(rel, lineno)
                    if caller is not None:
                        for m in _JS_THEN_RE.finditer(line_text):
                            cb_name = m.group(1).rsplit(".", 1)[-1]
                            if cb_name in GENERIC_UTILITY_NAMES or cb_name in {"function", "async"}:
                                continue
                            dst_id = self._find_preferred_symbol(rel, cb_name)
                            if (
                                dst_id
                                and dst_id != caller.symbol_id
                                and self.symbols[dst_id].kind in {"function", "method"}
                            ):
                                self._upgrade_or_add_edge(
                                    caller.symbol_id,
                                    dst_id,
                                    "callback",
                                    lineno,
                                    confidence=0.85,
                                    detail=f"promise_cb:{cb_name}",
                                )
                        for m in _JS_TIMER_RE.finditer(line_text):
                            cb_name = m.group(1).rsplit(".", 1)[-1]
                            if cb_name in GENERIC_UTILITY_NAMES or cb_name in {"function", "async"}:
                                continue
                            dst_id = self._find_preferred_symbol(rel, cb_name)
                            if (
                                dst_id
                                and dst_id != caller.symbol_id
                                and self.symbols[dst_id].kind in {"function", "method"}
                            ):
                                self._upgrade_or_add_edge(
                                    caller.symbol_id,
                                    dst_id,
                                    "async_task",
                                    lineno,
                                    confidence=0.85,
                                    detail=f"js_timer:{cb_name}",
                                )
                        imported_js = {
                            res for _, _, _, res in self.imports_by_file.get(rel, ()) if res
                        }
                        for m in _JS_CALL_RE.finditer(line_text):
                            callee_bare = m.group(1).rsplit(".", 1)[-1]
                            if callee_bare in _SKIP_JS_CB_CALLEES:
                                continue
                            for raw_arg in m.group(2).split(","):
                                arg_tok = raw_arg.strip()
                                if (
                                    not re.match(r"^[A-Za-z_$][\w$]*$", arg_tok)
                                    or arg_tok in GENERIC_UTILITY_NAMES
                                    or arg_tok in {"req", "res", "next", "err", "error", "data"}
                                ):
                                    continue
                                for cand in self.by_name.get(arg_tok, ()):
                                    csym = self.symbols[cand]
                                    if (
                                        cand != caller.symbol_id
                                        and csym.kind in {"function", "method"}
                                        and csym.family == caller.family
                                        and (csym.file_path == rel or csym.file_path in imported_js)
                                    ):
                                        self._upgrade_or_add_edge(
                                            caller.symbol_id,
                                            cand,
                                            "callback",
                                            lineno,
                                            confidence=0.72,
                                            detail=f"callback:{arg_tok}",
                                        )
                                        break

                # 3c. Go goroutine dispatch (`go fn(...)` / `go obj.Method(...)`)
                elif lang == "go":
                    for m in _GO_LAUNCH_RE.finditer(line_text):
                        qual, fn_name = m.groups()
                        if fn_name == "func" or fn_name in GENERIC_UTILITY_NAMES:
                            continue
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is None:
                            continue
                        dst_id = None
                        if qual:
                            inferred = var_types.get((caller.symbol_id, qual), [])
                            if inferred:
                                for tid in self._resolve_type_ids(rel, inferred[0], caller.family):
                                    mids = self.methods_by_class.get(tid, {}).get(fn_name, ())
                                    if mids:
                                        dst_id = mids[0]
                                        break
                        if dst_id is None:
                            dst_id = self._find_preferred_symbol(rel, fn_name)
                        if dst_id and dst_id != caller.symbol_id:
                            self._upgrade_or_add_edge(
                                caller.symbol_id,
                                dst_id,
                                "async_task",
                                lineno,
                                confidence=0.88,
                                detail=f"goroutine:{fn_name}",
                            )

                # 3d. Java/Kotlin Spring publishEvent(...) & CompletableFuture/executor async refs
                elif lang in {"java", "kotlin"}:
                    for m in _SPRING_PUB_NEW_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is not None:
                            spring_emitters[m.group(1)].append((caller.symbol_id, lineno))
                    for m in _SPRING_PUB_VAR_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is not None:
                            for tname in var_types.get((caller.symbol_id, m.group(1)), ()):
                                spring_emitters[tname].append((caller.symbol_id, lineno))
                    for m in _JVM_ASYNC_METHOD_REF_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is None:
                            continue
                        target_owner, method_name = m.groups()
                        dst_id: str | None = None
                        if target_owner == "this" and caller.parent_name:
                            cid = local_classes.get(caller.parent_name)
                            if cid:
                                mids = self.methods_by_class.get(cid, {}).get(method_name, ())
                                dst_id = mids[0] if mids else None
                        if dst_id is None:
                            owner_types = var_types.get((caller.symbol_id, target_owner), [])
                            if not owner_types and caller.parent_name in local_classes:
                                owner_types = list(
                                    self._di_field_types.get(
                                        (local_classes[caller.parent_name], target_owner), ()
                                    )
                                )
                            if not owner_types and target_owner in self.classes_by_name:
                                owner_types = [target_owner]
                            for ot in owner_types:
                                for tid in self._resolve_type_ids(rel, ot, caller.family):
                                    mids = self.methods_by_class.get(tid, {}).get(method_name, ())
                                    if mids:
                                        dst_id = mids[0]
                                        break
                                if dst_id:
                                    break
                        if dst_id is None:
                            dst_id = self._find_preferred_symbol(rel, method_name)
                        if dst_id and dst_id != caller.symbol_id:
                            self._upgrade_or_add_edge(
                                caller.symbol_id,
                                dst_id,
                                "async_task",
                                lineno,
                                confidence=0.88,
                                detail=f"jvm_async:{target_owner}::{method_name}",
                            )
                    for m in _QUARTZ_NEW_JOB_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is None:
                            continue
                        arg = m.group(1)
                        hints: list[str] = []
                        if arg.endswith(".class"):
                            hints.append(arg[:-6])
                        else:
                            # Trace local variable assignment like `jobClass = getQuartzJobClass(...)`
                            c_body = "\n".join(
                                lines[max(0, caller.line_start - 1) : min(len(lines), caller.line_end)]
                            )
                            assign_m = re.search(
                                rf"\b{re.escape(arg)}\s*=\s*([A-Za-z_]\w*)\s*\(", c_body
                            )
                            if assign_m:
                                helper_name = assign_m.group(1)
                                helper_sids = (
                                    self.methods_by_class.get(
                                        local_classes.get(caller.parent_name or "", ""), {}
                                    ).get(helper_name, ())
                                )
                                for hsid in helper_sids:
                                    hsym = self.symbols[hsid]
                                    h_body = "\n".join(
                                        lines[
                                            max(0, hsym.line_start - 1) : min(len(lines), hsym.line_end)
                                        ]
                                    )
                                    for cls_lit in _JAVA_CLASS_LITERAL_RE.findall(h_body):
                                        if cls_lit not in hints:
                                            hints.append(cls_lit)
                            for cls_lit in _JAVA_CLASS_LITERAL_RE.findall(c_body):
                                if cls_lit not in hints:
                                    hints.append(cls_lit)
                        quartz_callers.append((caller.symbol_id, rel, lineno, hints))
                    if _QUARTZ_SCHEDULE_RE.search(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is not None:
                            quartz_callers.append((caller.symbol_id, rel, lineno, []))
                    for m in _JVM_NEW_TASK_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is not None:
                            jvm_task_callers.append((caller.symbol_id, rel, lineno, m.group(1)))

            # 3e. File-level framework middleware & Spring @Async / @EventListener discovery.
            if lang == "python":
                if "MIDDLEWARE" in source:
                    for m in _DJANGO_MW_BLOCK_RE.finditer(source):
                        block = m.group(1) or m.group(2) or ""
                        for entry in re.findall(r"['\"]([A-Za-z_][\w.]*)['\"]", block):
                            cls_name = entry.rsplit(".", 1)[-1]
                            if cls_name and cls_name not in GENERIC_UTILITY_NAMES:
                                django_mw_targets.append((cls_name, entry))
                if "include_router" in source or "APIRouter" in source:
                    local_router_mws: dict[str, list[str]] = defaultdict(list)
                    for m in _FASTAPI_ROUTER_DEF_RE.finditer(source):
                        rvar = m.group(1)
                        args_txt = _extract_balanced_call_args(source, m.end() - 1)
                        for dep in _PY_DEPENDS_RE.findall(args_txt):
                            dep_name = dep.rsplit(".", 1)[-1]
                            local_router_mws[rvar].append(dep_name)
                            fastapi_local_router_mws[(rel, rvar)].append(dep_name)
                    for m in re.finditer(r"\binclude_router\s*\(", source):
                        args_txt = _extract_balanced_call_args(source, m.end() - 1)
                        first_arg = args_txt.split(",", 1)[0].strip()
                        rvar = first_arg.rsplit(".", 1)[-1]
                        deps = [d.rsplit(".", 1)[-1] for d in _PY_DEPENDS_RE.findall(args_txt)]
                        if not deps:
                            continue
                        # Find the file where rvar was imported from (or local file).
                        target_files: set[str] = set()
                        for _mod, imp_name, alias, resolved in self.imports_by_file.get(rel, ()):
                            if resolved and rvar in {imp_name, alias}:
                                target_files.add(resolved)
                        if not target_files and rvar in local_router_mws:
                            fastapi_local_router_mws[(rel, rvar)].extend(deps)
                        elif not target_files:
                            target_files.add(rel)
                        for tf in target_files:
                            fastapi_router_mws[tf].extend(deps)
                # Flask @app.before_request / @bp.before_request hooks in this file
                before_req_ids: list[str] = []
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"function", "method"}:
                        dec_blob = (
                            " ".join(str(d) for d in sym.decorators)
                            + "\n"
                            + (lines[sym.line_start - 2] if sym.line_start >= 2 else "")
                        )
                        if _FLASK_BEFORE_REQ_RE.search(dec_blob):
                            before_req_ids.append(sid)
                if before_req_ids:
                    for sid in sids:
                        sym = self.symbols[sid]
                        if (sym.is_entrypoint or sym.kind == "route") and sid not in before_req_ids:
                            for mw_id in before_req_ids:
                                if self._add_edge(
                                    SupergraphEdge(
                                        src_id=sid,
                                        dst_id=mw_id,
                                        edge_kind="middleware",
                                        line=sym.line_start,
                                        confidence=0.84,
                                        detail=f"flask_before_request:{self.symbols[mw_id].qualified_name}",
                                    )
                                ):
                                    self._route_middleware[sid].append(mw_id)
                # Django urls.py route registrations
                if rel.endswith("urls.py") or "urlpatterns" in source:
                    for um in _DJANGO_URL_RE.finditer(source):
                        target_expr = um.group(1).strip()
                        view_tok = target_expr.rsplit(".", 1)[-1]
                        if not view_tok or view_tok in {"include", "RedirectView"}:
                            continue
                        vid = self._find_preferred_symbol(rel, view_tok)
                        if vid is None and "." in target_expr:
                            mod_alias = target_expr.split(".", 1)[0]
                            for _mod, imp_name, alias, resolved in self.imports_by_file.get(rel, ()):
                                if resolved and mod_alias in {imp_name, alias}:
                                    for csid in self.by_file.get(resolved, ()):
                                        if self.symbols[csid].name == view_tok:
                                            vid = csid
                                            break
                        if vid is not None:
                            self.symbols[vid].is_entrypoint = True

            elif lang == "go":
                group_mws: dict[str, list[str]] = defaultdict(list)
                if ".Group(" in source or ".Use(" in source:
                    for m in _GIN_GROUP_RE.finditer(source):
                        gvar, parent_var, raw_args = m.groups()
                        inherited = list(group_mws.get(parent_var, ()))
                        if raw_args:
                            for part in raw_args.split(","):
                                tok = part.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                                if (
                                    re.match(r"^[A-Za-z_]\w*$", tok)
                                    and tok not in GENERIC_UTILITY_NAMES
                                ):
                                    inherited.append(tok)
                        group_mws[gvar] = list(dict.fromkeys(inherited))
                    for m in _GIN_USE_RE.finditer(source):
                        gvar, raw_args = m.groups()
                        for part in raw_args.split(","):
                            tok = part.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if re.match(r"^[A-Za-z_]\w*$", tok) and tok not in GENERIC_UTILITY_NAMES:
                                if tok not in group_mws[gvar]:
                                    group_mws[gvar].append(tok)

                def _resolve_go_handler(expr: str, lineno: int) -> str | None:
                    clean = expr.split("(", 1)[0].strip()
                    if "." in clean:
                        obj_name, meth_name = clean.rsplit(".", 1)
                        encl = self._enclosing_symbol(rel, lineno)
                        if encl is not None:
                            for ot in var_types.get((encl.symbol_id, obj_name), ()):
                                for tid in self._resolve_type_ids(rel, ot, "go"):
                                    mids = self.methods_by_class.get(tid, {}).get(meth_name, ())
                                    if mids:
                                        return mids[0]
                        return self._find_preferred_symbol(rel, meth_name)
                    return self._find_preferred_symbol(rel, clean)

                for m in _GIN_ROUTE_RE.finditer(source):
                    gvar, raw_args = m.groups()
                    lineno = source.count("\n", 0, m.start()) + 1
                    args = [a.strip() for a in raw_args.split(",") if a.strip()]
                    if not args:
                        continue
                    handler_id = _resolve_go_handler(args[-1], lineno)
                    if handler_id is not None:
                        self.symbols[handler_id].is_entrypoint = True
                    else:
                        encl = self._enclosing_symbol(rel, lineno)
                        handler_id = encl.symbol_id if encl else None
                    mws = list(group_mws.get(gvar, ()))
                    if len(args) >= 2:
                        for part in args[:-1]:
                            tok = part.split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if re.match(r"^[A-Za-z_]\w*$", tok) and tok not in GENERIC_UTILITY_NAMES:
                                mws.append(tok)
                    if handler_id is not None and mws:
                        for mw_name in dict.fromkeys(mws):
                            self._link_middleware_target(handler_id, rel, mw_name, lineno)

                for m in _GO_HTTP_HANDLE_RE.finditer(source):
                    lineno = source.count("\n", 0, m.start()) + 1
                    handler_id = _resolve_go_handler(m.group(1), lineno)
                    if handler_id is not None:
                        self.symbols[handler_id].is_entrypoint = True

            elif lang == "php" and "Route::" in source:
                for rm in _LARAVEL_ROUTE_RE.finditer(source):
                    stmt = rm.group(1)
                    lineno = source.count("\n", 0, rm.start()) + 1
                    route_id: str | None = None
                    if arr_m := re.search(
                        r"\[\s*\\?([A-Za-z_\\][\w\\]*)::class\s*,\s*['\"]([A-Za-z_]\w*)['\"]\s*\]",
                        stmt,
                    ):
                        ctrl_name = _strip_php_type(arr_m.group(1))
                        meth_name = arr_m.group(2)
                        for cid in self.classes_by_name.get(ctrl_name, ()):
                            mids = self.methods_by_class.get(cid, {}).get(meth_name, ())
                            if mids:
                                route_id = mids[0]
                                break
                    elif str_m := re.search(r"['\"]([A-Za-z_\\][\w\\]*)@([A-Za-z_]\w*)['\"]", stmt):
                        ctrl_name = _strip_php_type(str_m.group(1))
                        meth_name = str_m.group(2)
                        for cid in self.classes_by_name.get(ctrl_name, ()):
                            mids = self.methods_by_class.get(cid, {}).get(meth_name, ())
                            if mids:
                                route_id = mids[0]
                                break
                    if route_id is not None:
                        self.symbols[route_id].is_entrypoint = True
                        for mw_m in _LARAVEL_MW_RE.finditer(stmt):
                            for raw_mw in re.findall(r"['\"]([A-Za-z_][\w.:-]*)['\"]", mw_m.group(1)):
                                mw_tok = raw_mw.split(":", 1)[0].rsplit(".", 1)[-1]
                                if mw_tok:
                                    self._link_middleware_target(route_id, rel, mw_tok, lineno)

            elif lang in {"java", "kotlin"}:
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"class", "interface"}:
                        c_dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + sym.signature
                        if _SPRING_FILTER_BASE_RE.search(sym.signature):
                            for mname in ("preHandle", "doFilterInternal", "doFilter"):
                                spring_filter_mids.extend(
                                    self.methods_by_class.get(sid, {}).get(mname, ())
                                )
                        if _QUARTZ_JOB_BASE_RE.search(sym.signature):
                            quartz_job_classes.add(sid)
                            quartz_job_classes.update(self.class_impls.get(sid, ()))
                        if _SPRING_ASPECT_ANN_RE.search(c_dec_blob):
                            pointcut_anns: dict[str, set[str]] = {}
                            class_methods = [
                                self.symbols[mid]
                                for mlist in self.methods_by_class.get(sid, {}).values()
                                for mid in mlist
                            ]
                            for ms in class_methods:
                                m_blob = " ".join(str(d) for d in ms.decorators) + "\n" + ms.signature
                                for pc_m in _SPRING_POINTCUT_RE.finditer(m_blob):
                                    anns = {
                                        tok.rsplit(".", 1)[-1]
                                        for tok in _SPRING_ANN_EXPR_RE.findall(pc_m.group(1))
                                        if tok
                                    }
                                    if anns:
                                        pointcut_anns[ms.name] = anns
                            for ms in class_methods:
                                m_blob = " ".join(str(d) for d in ms.decorators) + "\n" + ms.signature
                                for adv_m in _SPRING_ADVICE_RE.finditer(m_blob):
                                    expr = adv_m.group(1)
                                    matched_anns: set[str] = set()
                                    for tok in _SPRING_ANN_EXPR_RE.findall(expr):
                                        if "." in tok or tok[:1].isupper():
                                            matched_anns.add(tok.rsplit(".", 1)[-1])
                                        else:
                                            pm = re.search(
                                                rf"\b([A-Z][A-Za-z0-9_]*)\s+{re.escape(tok)}\b",
                                                ms.signature,
                                            )
                                            if pm:
                                                matched_anns.add(pm.group(1))
                                    for ref_name in re.findall(r"\b([A-Za-z_]\w*)\s*\(\s*\)", expr):
                                        matched_anns.update(pointcut_anns.get(ref_name, ()))
                                    for ann_name in matched_anns:
                                        spring_aspect_advices[ann_name].append(
                                            (ms.symbol_id, ms.line_start)
                                        )
                    elif sym.kind in {"method", "function"}:
                        dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + sym.signature
                        if _SPRING_ROUTE_DECORATOR_RE.search(dec_blob):
                            sym.is_entrypoint = True
                        if "@Async" in dec_blob:
                            spring_async_ids.add(sid)
                        for ann_name in _JAVA_METHOD_ANN_RE.findall(
                            " ".join(str(d) for d in sym.decorators)
                        ):
                            if ann_name not in _NON_AOP_JAVA_ANNS:
                                jvm_annotated_methods[ann_name].append(sid)
                        ev_m = _SPRING_EVENT_ANN_RE.search(dec_blob)
                        if ev_m:
                            ev_type = ev_m.group(1)
                            if not ev_type:
                                if paren := re.search(
                                    r"\(([^)]*)\)",
                                    re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", sym.signature),
                                ):
                                    first_param = paren.group(1).split(",", 1)[0].strip().split()
                                    if first_param:
                                        ev_type = _strip_generics(first_param[0])
                            if ev_type and re.match(r"^[A-Z][A-Za-z0-9_]*$", ev_type):
                                spring_listeners[ev_type].append((sid, sym.line_start))

        # Wire literal event_topic edges.
        for topic, emits in emitters.items():
            subs = listeners.get(topic)
            if not subs:
                continue
            for src_id, lineno in emits:
                for dst_id, _ in subs[:max_impls_per_interface]:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=src_id,
                            dst_id=dst_id,
                            edge_kind="event_topic",
                            line=lineno,
                            confidence=0.8,
                            detail=f"topic:{topic}",
                        )
                    )

        # Wire Spring @EventListener <-> publishEvent edges.
        for ev_type, emits in spring_emitters.items():
            subs = spring_listeners.get(ev_type)
            if not subs:
                continue
            for src_id, lineno in emits:
                for dst_id, _ in subs[:max_impls_per_interface]:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=src_id,
                            dst_id=dst_id,
                            edge_kind="event_topic",
                            line=lineno,
                            confidence=0.86,
                            detail=f"spring_event:{ev_type}",
                        )
                    )

        # Upgrade calls targeting Spring @Async methods to async_task.
        if spring_async_ids:
            for async_id in spring_async_ids:
                for edge in list(self.in_edges.get(async_id, ())):
                    if edge.edge_kind == "direct":
                        self._upgrade_or_add_edge(
                            edge.src_id,
                            async_id,
                            "async_task",
                            edge.line,
                            confidence=0.9,
                            detail="spring_async",
                        )

        # Wire Spring AOP @Aspect advice edges to annotated JVM methods.
        for ann_name, advices in spring_aspect_advices.items():
            targets = jvm_annotated_methods.get(ann_name)
            if not targets:
                continue
            for target_sid in targets[:80]:
                target_sym = self.symbols[target_sid]
                for advice_sid, _ in advices[:max_impls_per_interface]:
                    if target_sid != advice_sid:
                        self._add_edge(
                            SupergraphEdge(
                                src_id=target_sid,
                                dst_id=advice_sid,
                                edge_kind="middleware",
                                line=target_sym.line_start,
                                confidence=0.88,
                                detail=f"spring_aop:@{ann_name}",
                            )
                        )

        # Wire Quartz JobBuilder / scheduleJob async bridges.
        if quartz_callers and quartz_job_classes:
            super_map: dict[str, list[str]] = defaultdict(list)
            for base_cid, impls in self.class_impls.items():
                for impl_cid in impls:
                    super_map[impl_cid].append(base_cid)

            def _job_entry_methods(job_cid: str) -> list[str]:
                entries: list[str] = []
                for mname in ("execute", "executeInternal"):
                    for mid in self.methods_by_class.get(job_cid, {}).get(mname, ()):
                        if not self.symbols[mid].is_declaration:
                            entries.append(mid)
                if not entries:
                    for base_cid in super_map.get(job_cid, ()):
                        for mname in ("execute", "executeInternal"):
                            for mid in self.methods_by_class.get(base_cid, {}).get(mname, ()):
                                if not self.symbols[mid].is_declaration:
                                    entries.append(mid)
                if not entries:
                    for mid in self.methods_by_class.get(job_cid, {}).get("doExecute", ()):
                        if not self.symbols[mid].is_declaration:
                            entries.append(mid)
                return list(dict.fromkeys(entries))

            # Ensure abstract execute() bridges to concrete doExecute() when lacking out-edges.
            for job_cid in quartz_job_classes:
                for exec_mid in self.methods_by_class.get(job_cid, {}).get("execute", ()):
                    exec_sym = self.symbols[exec_mid]
                    if exec_sym.is_declaration:
                        continue
                    has_do_edge = any(
                        self.symbols[e.dst_id].name == "doExecute"
                        for e in self.out_edges.get(exec_mid, ())
                    )
                    if not has_do_edge:
                        for sub_cid in self.class_impls.get(job_cid, ())[:max_impls_per_interface]:
                            for do_mid in self.methods_by_class.get(sub_cid, {}).get("doExecute", ()):
                                if not self.symbols[do_mid].is_declaration:
                                    self._add_edge(
                                        SupergraphEdge(
                                            src_id=exec_mid,
                                            dst_id=do_mid,
                                            edge_kind="polymorphic_impl",
                                            line=self.symbols[do_mid].line_start,
                                            confidence=0.86,
                                            detail="quartz_do_execute",
                                        )
                                    )

            linked_quartz_callers: set[str] = set()
            # Process explicit/hinted JobBuilder.newJob callers first.
            for caller_id, rel, lineno, hints in quartz_callers:
                if not hints:
                    continue
                matched_cids: list[tuple[str, float, str]] = []
                for hint in hints:
                    for cid in self.classes_by_name.get(hint, ()):
                        if cid in quartz_job_classes:
                            conf = 0.9 if len(hints) == 1 else 0.88
                            matched_cids.append((cid, conf, f"quartz_job:{hint}"))
                if matched_cids:
                    for cid, conf, detail in matched_cids[:max_impls_per_interface]:
                        for entry_mid in _job_entry_methods(cid):
                            if caller_id != entry_mid:
                                self._add_edge(
                                    SupergraphEdge(
                                        src_id=caller_id,
                                        dst_id=entry_mid,
                                        edge_kind="async_task",
                                        line=lineno,
                                        confidence=conf,
                                        detail=detail,
                                    )
                                )
                                linked_quartz_callers.add(caller_id)
            # Fallback for unresolved JobBuilder.newJob / scheduler.scheduleJob callers.
            for caller_id, rel, lineno, _hints in quartz_callers:
                if caller_id in linked_quartz_callers:
                    continue
                caller_mod = rel.split("/", 1)[0] if "/" in rel else ""
                ordered_jobs = sorted(
                    quartz_job_classes,
                    key=lambda cid: (
                        0 if self.symbols[cid].file_path.split("/", 1)[0] == caller_mod else 1,
                        self.symbols[cid].file_path,
                    ),
                )
                for cid in ordered_jobs[:max_impls_per_interface]:
                    for entry_mid in _job_entry_methods(cid):
                        if caller_id != entry_mid:
                            self._add_edge(
                                SupergraphEdge(
                                    src_id=caller_id,
                                    dst_id=entry_mid,
                                    edge_kind="async_task",
                                    line=lineno,
                                    confidence=0.82,
                                    detail="quartz_schedule",
                                )
                            )
                            linked_quartz_callers.add(caller_id)

        # Wire Java executor/Thread inline task instantiations (`submit(new MyRunnable())`).
        for caller_id, rel, lineno, task_cls in jvm_task_callers:
            for cid in self.classes_by_name.get(task_cls, ())[:max_impls_per_interface]:
                for mname in ("run", "call"):
                    for mid in self.methods_by_class.get(cid, {}).get(mname, ()):
                        if caller_id != mid and not self.symbols[mid].is_declaration:
                            self._add_edge(
                                SupergraphEdge(
                                    src_id=caller_id,
                                    dst_id=mid,
                                    edge_kind="async_task",
                                    line=lineno,
                                    confidence=0.88,
                                    detail=f"jvm_task:{task_cls}",
                                )
                            )

        # Wire Spring global HandlerInterceptor / OncePerRequestFilter to controller entrypoints.
        if spring_filter_mids:
            jvm_entries = [
                sid
                for sid, sym in self.symbols.items()
                if sym.language in {"java", "kotlin"}
                and sym.kind in {"method", "function", "route"}
                and (
                    sym.is_entrypoint
                    or sym.kind == "route"
                    or _SPRING_ROUTE_DECORATOR_RE.search(
                        " ".join(str(d) for d in sym.decorators) + "\n" + sym.signature
                    )
                )
            ][:40]
            for ep_id in jvm_entries:
                ep_sym = self.symbols[ep_id]
                for mw_id in spring_filter_mids[:8]:
                    if ep_id != mw_id and self._add_edge(
                        SupergraphEdge(
                            src_id=ep_id,
                            dst_id=mw_id,
                            edge_kind="middleware",
                            line=ep_sym.line_start,
                            confidence=0.82,
                            detail=f"spring_filter:{self.symbols[mw_id].qualified_name}",
                        )
                    ):
                        self._route_middleware[ep_id].append(mw_id)

        # Wire Django MIDDLEWARE classes to Python view entrypoints.
        if django_mw_targets:
            resolved_django_mws: list[tuple[str, str]] = []
            for cls_name, dotted in django_mw_targets:
                cands = [
                    cid
                    for cid in self.classes_by_name.get(cls_name, ())
                    if self.symbols[cid].language == "python"
                ]
                if not cands:
                    continue
                mod_suffix = dotted.rsplit(".", 1)[0].replace(".", "/")
                chosen = next(
                    (cid for cid in cands if mod_suffix in self.symbols[cid].file_path),
                    cands[0],
                )
                target_id = chosen
                for mname in ("__call__", "process_request", "process_view"):
                    mids = self.methods_by_class.get(chosen, {}).get(mname, ())
                    if mids:
                        target_id = mids[0]
                        break
                resolved_django_mws.append((cls_name, target_id))
            if resolved_django_mws:
                py_entries = [
                    sid
                    for sid, sym in self.symbols.items()
                    if sym.language == "python"
                    and (sym.is_entrypoint or sym.kind == "route")
                    and sym.kind in {"function", "method", "route"}
                ][:40]
                for ep_id in py_entries:
                    ep_sym = self.symbols[ep_id]
                    for cls_name, mw_id in resolved_django_mws:
                        if ep_id != mw_id and self._add_edge(
                            SupergraphEdge(
                                src_id=ep_id,
                                dst_id=mw_id,
                                edge_kind="middleware",
                                line=ep_sym.line_start,
                                confidence=0.84,
                                detail=f"django_middleware:{cls_name}",
                            )
                        ):
                            self._route_middleware[ep_id].append(mw_id)

        # Wire FastAPI include_router / APIRouter(dependencies=[Depends(mw)]).
        for router_file, mw_names in fastapi_router_mws.items():
            dedup_mws = list(dict.fromkeys(mw_names))
            for sid in self.by_file.get(router_file, ()):
                sym = self.symbols[sid]
                if sym.is_entrypoint or sym.kind == "route":
                    for mw_name in dedup_mws:
                        self._link_middleware_target(sid, router_file, mw_name, sym.line_start)
        for (router_file, rvar), mw_names in fastapi_local_router_mws.items():
            dedup_mws = list(dict.fromkeys(mw_names))
            rlines = self._read_lines(router_file)
            for idx, ltxt in enumerate(rlines, 1):
                if m := _FASTAPI_ROUTE_DEC_RE.search(ltxt):
                    if m.group(1) == rvar:
                        # Handler def follows decorator.
                        encl = self._enclosing_symbol(router_file, idx + 1)
                        if encl is not None:
                            for mw_name in dedup_mws:
                                self._link_middleware_target(
                                    encl.symbol_id, router_file, mw_name, idx
                                )

        # Wire C/C++ function-pointer calls to bound target functions.
        if self._c_fnptr_targets:
            for caller_id, _caller_file, callee_name, qualifier, line in unresolved_edges:
                caller = self.symbols[caller_id]
                if caller.family != "native" or callee_name in GENERIC_UTILITY_NAMES:
                    continue
                targets: list[str] = []
                if qualifier:
                    q_var = qualifier.split(".", 1)[0].split("->", 1)[0].strip()
                    targets.extend(self._c_fnptr_var_targets.get((q_var, callee_name), ()))
                if not targets:
                    targets.extend(self._c_fnptr_targets.get(callee_name, ()))
                for dst_id in targets[:max_impls_per_interface]:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=dst_id,
                            edge_kind="polymorphic_impl",
                            line=line,
                            confidence=0.8,
                            detail=f"fnptr:{callee_name}",
                        )
                    )

        def infer_qualifier_types(
            caller_id: str, caller_file: str, qualifier: str
        ) -> tuple[str | None, list[str]]:
            caller = self.symbols[caller_id]
            clean_qual = qualifier.strip()
            inferred: list[str] = []
            field_name: str | None = None
            # self.foo / this.foo
            if clean_qual.startswith(("self.", "this.")):
                field_name = clean_qual.split(".", 1)[1].split(".", 1)[0]
                if caller.parent_name:
                    for cid in self.classes_by_name.get(caller.parent_name, ()):
                        if self.symbols[cid].file_path == caller_file:
                            inferred.extend(self._di_field_types.get((cid, field_name), ()))
            # $this->foo / this->foo (PHP)
            elif clean_qual.startswith(("$this->", "this->")):
                field_name = clean_qual.split("->", 1)[1].split("->", 1)[0]
                if caller.parent_name:
                    for cid in self.classes_by_name.get(caller.parent_name, ()):
                        if self.symbols[cid].file_path == caller_file:
                            inferred.extend(self._di_field_types.get((cid, field_name), ()))
            elif "." not in clean_qual and "->" not in clean_qual:
                var_name = (
                    clean_qual[1:]
                    if caller.language == "php" and clean_qual.startswith("$")
                    else clean_qual
                )
                field_name = var_name
                inferred.extend(var_types.get((caller_id, var_name), ()))
                if caller.parent_name:
                    for cid in self.classes_by_name.get(caller.parent_name, ()):
                        if self.symbols[cid].file_path == caller_file:
                            inferred.extend(self._di_field_types.get((cid, var_name), ()))
            elif "." in clean_qual:
                # e.g. Go receiver field access (`h.svc`) or nested object field (`ctrl.service`).
                parts = clean_qual.split(".", 1)
                owner_var, field_name = parts[0], parts[1].split(".", 1)[0]
                owner_types = list(var_types.get((caller_id, owner_var), ()))
                if not owner_types and caller.parent_name:
                    owner_types = [caller.parent_name]
                for ot in owner_types:
                    for tid in self._resolve_type_ids(caller_file, ot, caller.family):
                        inferred.extend(self._di_field_types.get((tid, field_name), ()))
            return field_name, inferred

        # Wire unresolved calls via field / constructor / var DI types.
        for caller_id, caller_file, callee_name, qualifier, line in unresolved_edges:
            if not qualifier:
                continue
            caller = self.symbols[caller_id]
            _field_name, inferred_types = infer_qualifier_types(caller_id, caller_file, qualifier)
            if inferred_types:
                self._link_member_call(
                    caller_id,
                    caller_file,
                    callee_name,
                    inferred_types,
                    line,
                    caller.family,
                    max_impls_per_interface,
                )

        # Upgrade resolved member calls on explicit DI fields/params (self.x / this.x / $this->x
        # / bare Java fields & Go interface params) to di_binding so multi-hop chain provenance
        # accurately marks injected dispatch.
        for caller_id, caller_file, dst_id, qualifier, line in resolved_qualified_edges:
            field_name, inferred_types = infer_qualifier_types(caller_id, caller_file, qualifier)
            if not inferred_types or not field_name:
                continue
            for edge in self.out_edges.get(caller_id, ()):
                if edge.dst_id == dst_id and edge.line == line and edge.edge_kind == "direct":
                    edge.edge_kind = "di_binding"
                    edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"
            for edge in self.in_edges.get(dst_id, ()):
                if edge.src_id == caller_id and edge.line == line and edge.edge_kind == "direct":
                    edge.edge_kind = "di_binding"
                    edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        cands = self.by_name.get(name, ())
        if not cands:
            return None
        imported = {res for _, _, _, res in self.imports_by_file.get(from_file, ()) if res}
        for sid in cands:
            if self.symbols[sid].file_path == from_file:
                return sid
        for sid in cands:
            if self.symbols[sid].file_path in imported:
                return sid
        return cands[0]

    def _link_middleware_target(
        self, caller_id: str, caller_file: str, target_name: str, line: int
    ) -> None:
        if target_name in GENERIC_UTILITY_NAMES:
            return
        dst_id = self._find_preferred_symbol(caller_file, target_name)
        if dst_id and dst_id != caller_id:
            self._add_edge(
                SupergraphEdge(
                    src_id=caller_id,
                    dst_id=dst_id,
                    edge_kind="middleware",
                    line=line,
                    confidence=0.9,
                    detail=target_name,
                )
            )
            self._route_middleware[caller_id].append(dst_id)

    def _build_ambiguous_edges(
        self,
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
    ) -> None:
        for caller_id, caller_file, callee_name, _qualifier, line in unresolved_edges:
            if callee_name in GENERIC_UTILITY_NAMES:
                continue
            # Skip if already augmented by DI/middleware/event on same line for same callee name.
            if any(
                e.line == line and self.symbols[e.dst_id].name == callee_name
                for e in self.out_edges.get(caller_id, ())
            ):
                continue
            caller = self.symbols[caller_id]
            caller_dir = posixpath.dirname(caller_file)
            imported = {res for _, _, _, res in self.imports_by_file.get(caller_file, ()) if res}
            cands = [
                sid
                for sid in self.by_name.get(callee_name, ())
                if sid != caller_id
                and not self.symbols[sid].is_declaration
                and self.symbols[sid].kind in {"function", "method", "route"}
                and self.symbols[sid].family == caller.family
                and (
                    self.symbols[sid].file_path in imported
                    or posixpath.dirname(self.symbols[sid].file_path) == caller_dir
                )
            ]
            if 2 <= len(cands) <= min(4, max_impls_per_interface):
                for dst_id in cands:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=dst_id,
                            edge_kind="ambiguous_candidate",
                            line=line,
                            confidence=0.45,
                            detail=f"ambiguous:{callee_name}",
                        )
                    )

    def _resolve_root_symbols(self, symbol_name: str, file_path: str | None = None) -> list[str]:
        if symbol_name in self.symbols:
            return [symbol_name]
        norm_file = _normalize_rel(file_path) if file_path else None
        matches: list[str] = []
        for sid, sym in self.symbols.items():
            if norm_file and sym.file_path != norm_file:
                continue
            if symbol_name in (sym.name, sym.qualified_name, sym.symbol_id):
                matches.append(sid)
        matches.sort(
            key=lambda s: (
                self.symbols[s].is_declaration,
                self.symbols[s].file_path,
                self.symbols[s].line_start,
            )
        )
        return matches

    def _node_dict(self, sid: str) -> dict[str, Any]:
        s = self.symbols[sid]
        return {
            "symbol_id": s.symbol_id,
            "name": s.name,
            "qualified_name": s.qualified_name,
            "kind": s.kind,
            "file_path": s.file_path,
            "line_start": s.line_start,
            "line_end": s.line_end,
            "is_entrypoint": s.is_entrypoint,
        }

    def trace_symbol(
        self,
        symbol_name: str,
        file_path: str | None = None,
        *,
        direction: Literal["incoming", "outgoing", "both"] = "both",
        max_hops: int = 8,
        include_polymorphic: bool = True,
        max_nodes: int = 80,
    ) -> dict[str, Any]:
        roots = self._resolve_root_symbols(symbol_name, file_path)
        if not roots:
            return {
                "found": False,
                "root": None,
                "nodes": [],
                "edges": [],
                "paths": [],
                "edge_kinds": [],
                "guards": [],
                "truncated": False,
            }
        root_id = roots[0]
        visited_nodes: dict[str, dict[str, Any]] = {root_id: self._node_dict(root_id)}
        collected_edges: list[dict[str, Any]] = []
        edge_kinds_seen: set[str] = set()
        paths: list[list[str]] = []
        truncated = False
        sides = ("incoming", "outgoing") if direction == "both" else (direction,)

        for side in sides:
            seen_side = {root_id}
            queue: deque[tuple[str, int, list[str]]] = deque([(root_id, 0, [root_id])])
            while queue:
                cur, depth, trail = queue.popleft()
                if depth >= max_hops:
                    continue
                edges = (
                    self.in_edges.get(cur, ())
                    if side == "incoming"
                    else self.out_edges.get(cur, ())
                )
                for edge in edges:
                    if not include_polymorphic and edge.edge_kind == "polymorphic_impl":
                        continue
                    nxt = edge.src_id if side == "incoming" else edge.dst_id
                    if nxt in trail:
                        continue
                    if nxt not in visited_nodes and len(visited_nodes) >= max_nodes:
                        truncated = True
                        break
                    visited_nodes.setdefault(nxt, self._node_dict(nxt))
                    edge_kinds_seen.add(edge.edge_kind)
                    collected_edges.append(
                        {
                            "src_id": edge.src_id,
                            "dst_id": edge.dst_id,
                            "edge_kind": edge.edge_kind,
                            "line": edge.line,
                            "confidence": edge.confidence,
                            "detail": edge.detail,
                        }
                    )
                    nxt_trail = [*trail, nxt]
                    if nxt not in seen_side:
                        seen_side.add(nxt)
                        if len(paths) < 40:
                            ordered = list(reversed(nxt_trail)) if side == "incoming" else nxt_trail
                            paths.append(
                                [
                                    f"{self.symbols[sid].file_path}:{self.symbols[sid].line_start} {self.symbols[sid].qualified_name}"
                                    for sid in ordered
                                ]
                            )
                        queue.append((nxt, depth + 1, nxt_trail))

        guards: list[dict[str, Any]] = []
        for sid in list(visited_nodes)[:25]:
            node = self.symbols[sid]
            lines = self._read_lines(node.file_path)
            if lines:
                guards.extend(
                    _extract_guards_from_lines(
                        node.file_path, node.qualified_name, lines, node.line_start, node.line_end
                    )[:4]
                )
        return {
            "found": True,
            "root": self._node_dict(root_id),
            "nodes": list(visited_nodes.values()),
            "edges": collected_edges,
            "paths": paths,
            "edge_kinds": sorted(edge_kinds_seen),
            "guards": guards[:30],
            "truncated": truncated,
        }

    def discover_builtin_sinks(self, *, max_sinks: int = 120) -> list[dict[str, Any]]:
        """Deterministically discover high-impact sinks across indexed non-test symbols."""
        hits: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()
        has_jinja_by_file: dict[str, bool] = {}
        for sym in self.symbols.values():
            if sym.kind not in {"function", "method", "route"} or TEST_PATH.search(sym.file_path):
                continue
            lines = self._read_lines(sym.file_path)
            if not lines:
                continue
            if sym.file_path not in has_jinja_by_file:
                has_jinja_by_file[sym.file_path] = bool(
                    sym.language == "python" and _JINJA_IMPORT_RE.search("\n".join(lines))
                )
            file_has_jinja = has_jinja_by_file[sym.file_path]
            start_idx = max(0, sym.line_start - 1)
            end_idx = min(len(lines), sym.line_end)
            for lineno in range(start_idx + 1, end_idx + 1):
                line_text = lines[lineno - 1]
                stripped = line_text.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                if _SAFE_SINK_LINE_RE.search(line_text):
                    continue
                matched_families = [
                    family_name for family_name, pat in _DANGEROUS_SINK_PATTERNS if pat.search(line_text)
                ]
                if file_has_jinja and _JINJA_BARE_TEMPLATE_RE.search(line_text):
                    if "ssti" not in matched_families:
                        matched_families.append("ssti")
                for family_name in matched_families:
                    if family_name == "sql_exec" and _SAFE_SQL_LINE_RE.search(line_text):
                        continue
                    key = (sym.file_path, lineno, family_name)
                    if key in seen:
                        continue
                    seen.add(key)
                    cwe_id, severity = _SINK_FAMILY_META.get(family_name, ("CWE-94", "high"))
                    hits.append(
                        {
                            "file_path": sym.file_path,
                            "line": lineno,
                            "pattern_id": f"ast-{family_name}",
                            "cwe_id": cwe_id,
                            "severity": severity,
                        }
                    )
        hits.sort(
            key=lambda h: (
                -_SEVERITY_RANK.get(h["severity"], 1),
                h["file_path"],
                h["line"],
                h["pattern_id"],
            )
        )
        return hits[:max_sinks]

    def trace_multi_hop_chains(
        self,
        entrypoints: Iterable[dict[str, Any] | str] = (),
        sinks: Iterable[dict[str, Any]] = (),
        *,
        max_hops: int = 8,
        max_chains: int = 60,
        include_polymorphic: bool = True,
    ) -> list[TracedCallChain]:
        ep_ids: set[str] = {sid for sid, sym in self.symbols.items() if sym.is_entrypoint}
        ep_labels: dict[str, str] = {}
        for item in entrypoints:
            if isinstance(item, dict):
                fpath = _normalize_rel(item.get("file_path"))
                line = int(item.get("line") or item.get("line_start") or 0)
                sym_name = str(item.get("symbol") or item.get("name") or "")
                matched = None
                if fpath and line:
                    matched = self._enclosing_symbol(fpath, line)
                if matched is None and sym_name:
                    ids = self._resolve_root_symbols(sym_name, fpath or None)
                    matched = self.symbols[ids[0]] if ids else None
                if matched is not None:
                    ep_ids.add(matched.symbol_id)
                    ep_labels.setdefault(matched.symbol_id, sym_name or matched.qualified_name)
            elif isinstance(item, str) and item in self.symbols:
                ep_ids.add(item)

        best_by_key: dict[tuple[str, str, str], tuple[tuple[Any, ...], TracedCallChain]] = {}
        for sink in sinks:
            sink_file = _normalize_rel(sink.get("file_path"))
            sink_line = int(sink.get("line") or sink.get("line_start") or 1)
            if not sink_file or TEST_PATH.search(sink_file):
                continue
            sink_node = self._enclosing_symbol(sink_file, sink_line)
            if sink_node is None:
                continue
            pattern_id = str(sink.get("pattern_id") or sink.get("rule_id") or "sink")
            cwe_id = sink.get("cwe_id")
            severity = str(sink.get("severity") or "high").lower()
            sink_label = f"{sink_file}:{sink_line} {pattern_id}"

            # Weighted sink-upward search (Dijkstra-style best-first over max_hops edges).
            heap: list[tuple[float, int, str, list[tuple[str, str]]]] = [
                (0.0, 0, sink_node.symbol_id, [(sink_node.symbol_id, "sink")])
            ]
            best_cost: dict[str, float] = {sink_node.symbol_id: 0.0}
            found_for_sink = 0
            while heap and found_for_sink < 6:
                cost, depth, cur, trail = heapq.heappop(heap)
                if cur in ep_ids and (depth > 0 or sink_node.symbol_id in ep_ids):
                    # trail is sink -> ... -> ep; reverse to ep -> ... -> sink
                    ordered = list(reversed(trail))
                    hops: list[dict[str, Any]] = []
                    edge_kinds: list[str] = []
                    files: list[str] = []
                    guards: list[dict[str, Any]] = []
                    for idx, (sid, ekind) in enumerate(ordered):
                        s = self.symbols[sid]
                        hop_kind = "entrypoint" if idx == 0 else ekind
                        if idx > 0:
                            edge_kinds.append(ekind)
                        hops.append(
                            {
                                "symbol_id": sid,
                                "symbol": s.qualified_name,
                                "file_path": s.file_path,
                                "line": sink_line if idx == len(ordered) - 1 else s.line_start,
                                "line_start": s.line_start,
                                "line_end": s.line_end,
                                "edge_kind": hop_kind,
                            }
                        )
                        if s.file_path not in files:
                            files.append(s.file_path)
                        lines = self._read_lines(s.file_path)
                        if lines:
                            guards.extend(
                                _extract_guards_from_lines(
                                    s.file_path, s.qualified_name, lines, s.line_start, s.line_end
                                )[:4]
                            )
                    # Include guards from FastAPI Depends / middleware attached to the entrypoint.
                    ep_id = ordered[0][0]
                    for mw_id in self._route_middleware.get(ep_id, ()):
                        mw_sym = self.symbols[mw_id]
                        mw_lines = self._read_lines(mw_sym.file_path)
                        if mw_lines:
                            guards.extend(
                                _extract_guards_from_lines(
                                    mw_sym.file_path,
                                    mw_sym.qualified_name,
                                    mw_lines,
                                    mw_sym.line_start,
                                    mw_sym.line_end,
                                )[:3]
                            )

                    ep_sym = self.symbols[ep_id]
                    ep_label = ep_labels.get(ep_id, ep_sym.qualified_name)
                    chain_id = hashlib.sha256(
                        f"{ep_id}->{sink_node.symbol_id}:{sink_line}:{pattern_id}".encode()
                    ).hexdigest()[:12]
                    has_ambig = any(k == "ambiguous_candidate" for k in edge_kinds)
                    is_cross_dir = len({posixpath.dirname(f) for f in files}) >= 2
                    rank_key = (
                        -_SEVERITY_RANK.get(severity, 1),
                        0 if is_cross_dir else 1,
                        1 if has_ambig else 0,
                        len(hops),
                        chain_id,
                    )
                    chain = TracedCallChain(
                        chain_id=chain_id,
                        entrypoint_id=ep_id,
                        entrypoint_label=ep_label,
                        entrypoint_file=ep_sym.file_path,
                        sink_id=sink_node.symbol_id,
                        sink_label=sink_label,
                        sink_file=sink_file,
                        sink_line=sink_line,
                        hops=hops,
                        files=files,
                        edge_kinds=edge_kinds,
                        guards_along_chain=guards[:24],
                        hop_count=len(hops),
                        cwe_id=cwe_id,
                        pattern_id=pattern_id,
                        severity=severity,
                    )
                    dedup_key = (ep_id, sink_node.symbol_id, pattern_id)
                    existing = best_by_key.get(dedup_key)
                    if existing is None or rank_key < existing[0]:
                        best_by_key[dedup_key] = (rank_key, chain)
                    found_for_sink += 1
                    # Keep exploring incoming callers even when the sink symbol is also an entrypoint
                    # (e.g., Java CompletableFuture / Spring async handler methods).
                if depth >= max_hops:
                    continue
                for edge in self.in_edges.get(cur, ()):
                    if not include_polymorphic and edge.edge_kind == "polymorphic_impl":
                        continue
                    prev = edge.src_id
                    if any(s == prev for s, _ in trail):
                        continue
                    new_cost = cost + _EDGE_COST.get(edge.edge_kind, 1.5)
                    # Allow up to slight relaxation so polymorphic/DI bridges aren't shadowed by one dead edge.
                    if prev in best_cost and new_cost > best_cost[prev] + 0.01:
                        continue
                    best_cost[prev] = min(best_cost.get(prev, new_cost), new_cost)
                    # Record edge_kind on the `cur` hop when reversing to ep->...->sink.
                    updated_trail = [*trail[:-1], (cur, edge.edge_kind), (prev, "entrypoint")]
                    heapq.heappush(heap, (new_cost, depth + 1, prev, updated_trail))

        ranked = sorted(best_by_key.values(), key=lambda pair: pair[0])
        return [chain for _, chain in ranked[:max_chains]]

    def _reverse_topo_sccs(self, node_ids: set[str]) -> list[str]:
        """Return sink-reachable subgraph symbols in callee-before-caller order (Tarjan SCC)."""
        adj: dict[str, list[str]] = {
            nid: sorted(
                {
                    e.dst_id
                    for e in self.out_edges.get(nid, ())
                    if e.dst_id in node_ids and e.dst_id != nid
                }
            )
            for nid in sorted(node_ids)
        }
        index_counter = 0
        indices: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        on_stack: set[str] = set()
        stack: list[str] = []
        order: list[str] = []

        def strongconnect(v: str) -> None:
            nonlocal index_counter
            indices[v] = index_counter
            lowlink[v] = index_counter
            index_counter += 1
            stack.append(v)
            on_stack.add(v)
            for w in adj.get(v, ()):
                if w not in indices:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            if lowlink[v] == indices[v]:
                comp: list[str] = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                order.extend(sorted(comp))

        for v in sorted(node_ids):
            if v not in indices:
                strongconnect(v)
        # Tarjan emits sinks/callees first when traversing caller -> callee edges!
        return order

    def compute_compositional_summaries(
        self,
        chains: Iterable[TracedCallChain],
        *,
        semantic_cache: Any | None = None,
        project_key: str = "",
        llm_summarizer: Callable[[dict[str, Any], str, list[dict[str, Any]]], dict[str, Any] | None]
        | None = None,
        max_llm_calls: int = 12,
    ) -> dict[str, CompositionalSummaryRecord]:
        chain_list = list(chains)
        if not chain_list:
            return {}
        subgraph_ids: set[str] = set()
        ambiguous_nodes: set[str] = set()
        for chain in chain_list:
            hops = chain.hops
            for idx, hop in enumerate(hops):
                sid = hop.get("symbol_id")
                if sid and sid in self.symbols:
                    subgraph_ids.add(sid)
                    if idx + 1 < len(hops) and hops[idx + 1].get("edge_kind") in {
                        "ambiguous_candidate",
                        "event_topic",
                    }:
                        ambiguous_nodes.add(sid)

        ordered = self._reverse_topo_sccs(subgraph_ids)
        summaries: dict[str, CompositionalSummaryRecord] = {}
        llm_calls = 0

        for sid in ordered:
            sym = self.symbols[sid]
            lines = self._read_lines(sym.file_path)
            raw_body = "\n".join(lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)])
            content_sha = hashlib.sha256(raw_body.encode("utf-8", "replace")).hexdigest()
            callee_ids = sorted(
                {e.dst_id for e in self.out_edges.get(sid, ()) if e.dst_id in summaries}
            )
            callee_payload = "|".join(
                f"{self.symbols[cid].qualified_name}:{summaries[cid].content_sha256}:{summaries[cid].callee_summary_sha256}"
                for cid in callee_ids
            )
            callee_sha = hashlib.sha256(callee_payload.encode("utf-8")).hexdigest()
            sym_key = f"{sym.file_path}::{sym.qualified_name}"
            is_ambiguous = sid in ambiguous_nodes or bool(_DYNAMIC_DISPATCH_RE.search(raw_body))

            cached = None
            if semantic_cache is not None:
                cached = semantic_cache.get_summary(sym_key, content_sha, callee_sha)
            if isinstance(cached, dict) and cached.get("symbol_key"):
                summaries[sid] = CompositionalSummaryRecord(
                    symbol_key=str(cached["symbol_key"]),
                    file_path=str(cached.get("file_path") or sym.file_path),
                    line_start=int(cached.get("line_start") or sym.line_start),
                    line_end=int(cached.get("line_end") or sym.line_end),
                    signature=str(cached.get("signature") or sym.signature),
                    content_sha256=str(cached.get("content_sha256") or content_sha),
                    callee_summary_sha256=str(cached.get("callee_summary_sha256") or callee_sha),
                    tainted_params_to_sink=list(cached.get("tainted_params_to_sink") or ()),
                    tainted_params_to_return=list(cached.get("tainted_params_to_return") or ()),
                    sanitizers=list(cached.get("sanitizers") or ()),
                    auth_checks=list(cached.get("auth_checks") or ()),
                    sinks_reached=list(cached.get("sinks_reached") or ()),
                    tier=str(cached.get("tier") or "ast"),
                    is_ambiguous_bridge=bool(cached.get("is_ambiguous_bridge", is_ambiguous)),
                )
                continue

            rec = self._tier1_ast_summary(
                sym,
                raw_body,
                sym_key,
                content_sha,
                callee_sha,
                [summaries[cid] for cid in callee_ids],
                is_ambiguous,
            )
            if is_ambiguous and llm_summarizer is not None and llm_calls < max_llm_calls:
                llm_calls += 1
                meta = {
                    "symbol_key": sym_key,
                    "file_path": sym.file_path,
                    "line_start": sym.line_start,
                    "line_end": sym.line_end,
                    "signature": sym.signature,
                }
                llm_out = llm_summarizer(
                    meta, raw_body, [summaries[cid].to_dict() for cid in callee_ids]
                )
                if isinstance(llm_out, Mapping):
                    rec = _merge_llm_summary(rec, llm_out)
            if semantic_cache is not None:
                semantic_cache.put_summary(
                    sym_key,
                    content_sha,
                    rec.to_dict(),
                    callee_sha,
                    project_key=project_key,
                    tier=rec.tier,
                )
            summaries[sid] = rec

        return {rec.symbol_key: rec for rec in summaries.values()}

    def _tier1_ast_summary(
        self,
        sym: _SymbolNode,
        raw_body: str,
        sym_key: str,
        content_sha: str,
        callee_sha: str,
        callee_summaries: list[CompositionalSummaryRecord],
        is_ambiguous: bool,
    ) -> CompositionalSummaryRecord:
        params = _extract_param_names(sym.signature, sym.language)
        local_sinks = [name for name, pat in _DANGEROUS_SINK_PATTERNS if pat.search(raw_body)]

        regex_sanitizers: list[str] = []
        regex_auth_checks: list[str] = []
        for line in raw_body.splitlines():
            if _AUTH_GUARD_RE.search(line):
                regex_auth_checks.append(line.strip()[:120])
            if _SANITIZER_RE.search(line):
                regex_sanitizers.append(line.strip()[:120])

        callee_map: dict[str, Any] = {}
        for c in callee_summaries:
            callee_map[c.symbol_key] = c
            short_qual = c.symbol_key.split("::", 1)[-1]
            callee_map.setdefault(short_qual, c)
            callee_map.setdefault(short_qual.rsplit(".", 1)[-1], c)

        tainted_to_sink: list[str] = []
        tainted_to_return: list[str] = []
        ml_sinks: list[str] = []
        ml_unsafe: list[str] = []
        ml_sans: list[str] = []
        ml_auth: list[str] = []

        if raw_body.strip():
            ml = analyze_function_taint(
                sym.language,
                raw_body,
                params,
                callee_summaries=callee_map or None,
            )
            tainted_to_sink.extend(ml.tainted_params_to_sink.keys())
            tainted_to_return.extend(ml.tainted_params_to_return)
            ml_sinks.extend(ml.sinks_reached)
            ml_unsafe.extend(f"unsafe:{u}" for u in ml.unsafe_constructs)
            ml_sans.extend(ml.sanitizers)
            ml_auth.extend(ml.auth_checks)

            # Retain _analyze_python_param_flow strictly as fallback when Tree-sitter
            # found no taint, no sanitizer, and regex still detected a local sink.
            if (
                sym.language == "python"
                and not tainted_to_sink
                and not tainted_to_return
                and not ml_sans
                and local_sinks
                and not callee_summaries
            ):
                py_t_sink, py_t_ret = _analyze_python_param_flow(raw_body, params, local_sinks)
                tainted_to_sink.extend(py_t_sink)
                tainted_to_return.extend(py_t_ret)

        sinks_reached = list(
            dict.fromkeys(
                [
                    *local_sinks,
                    *ml_sinks,
                    *ml_unsafe,
                    *(s for c in callee_summaries for s in c.sinks_reached),
                ]
            )
        )
        sanitizers = list(dict.fromkeys([*ml_sans, *regex_sanitizers]))
        auth_checks = list(dict.fromkeys([*ml_auth, *regex_auth_checks]))

        return CompositionalSummaryRecord(
            symbol_key=sym_key,
            file_path=sym.file_path,
            line_start=sym.line_start,
            line_end=sym.line_end,
            signature=sym.signature,
            content_sha256=content_sha,
            callee_summary_sha256=callee_sha,
            tainted_params_to_sink=sorted(set(tainted_to_sink)),
            tainted_params_to_return=sorted(set(tainted_to_return)),
            sanitizers=sanitizers[:10],
            auth_checks=auth_checks[:10],
            sinks_reached=sinks_reached[:16],
            tier="ast",
            is_ambiguous_bridge=is_ambiguous,
        )

    def build_call_chain_packet(
        self,
        chain: TracedCallChain,
        summaries: Mapping[str, CompositionalSummaryRecord] | None = None,
        *,
        max_lines_per_hop: int = 80,
        max_total_chars: int = 16000,
    ) -> dict[str, Any]:
        sum_map = summaries or {}
        hop_packets: list[dict[str, Any]] = []
        used_chars = 0
        truncated = False
        for idx, hop in enumerate(chain.hops):
            sid = hop.get("symbol_id")
            node = self.symbols.get(sid) if sid else None
            if node is not None:
                body, start, end = self._symbol_source(node, max_lines=max_lines_per_hop)
                sym_key = f"{node.file_path}::{node.qualified_name}"
            else:
                body, start, end = (
                    "",
                    int(hop.get("line_start") or hop.get("line") or 1),
                    int(hop.get("line_end") or hop.get("line") or 1),
                )
                sym_key = f"{hop.get('file_path')}::{hop.get('symbol')}"
            remaining = max_total_chars - used_chars
            if remaining <= 200:
                truncated = True
                break
            if len(body) > remaining:
                body = body[: max(0, remaining - 20)].rstrip() + "\n... [truncated]"
                truncated = True
            used_chars += len(body)
            rec = sum_map.get(sym_key)
            entry: dict[str, Any] = {
                "step": idx + 1,
                "edge_kind": hop.get("edge_kind", "direct"),
                "symbol": hop.get("symbol"),
                "file_path": hop.get("file_path"),
                "line_start": start,
                "line_end": end,
                "code": body,
            }
            if rec is not None:
                entry["summary"] = {
                    "tainted_params_to_sink": rec.tainted_params_to_sink,
                    "tainted_params_to_return": rec.tainted_params_to_return,
                    "sanitizers": rec.sanitizers,
                    "auth_checks": rec.auth_checks,
                    "sinks_reached": rec.sinks_reached,
                    "tier": rec.tier,
                }
            hop_packets.append(entry)
        sanitized_hops: list[dict[str, Any]] = []
        sink_has_taint = False
        upstream_propagates = False
        auth_guard_count = sum(
            1 for g in chain.guards_along_chain if g.get("kind") == "auth_check"
        )
        for idx, entry in enumerate(hop_packets):
            summary = entry.get("summary")
            if not isinstance(summary, dict):
                continue
            sans = list(summary.get("sanitizers") or ())
            if sans:
                sanitized_hops.append(
                    {
                        "step": entry["step"],
                        "symbol": entry["symbol"],
                        "sanitizers": sans,
                    }
                )
            if summary.get("auth_checks"):
                auth_guard_count += len(summary["auth_checks"])
            is_sink = idx == len(hop_packets) - 1
            if is_sink and (summary.get("tainted_params_to_sink") or summary.get("sinks_reached")):
                sink_has_taint = True
            if not is_sink and (
                summary.get("tainted_params_to_sink") or summary.get("tainted_params_to_return")
            ):
                upstream_propagates = True
        if len(hop_packets) == 1:
            taint_connected = sink_has_taint and not sanitized_hops
        else:
            taint_connected = sink_has_taint and upstream_propagates and not sanitized_hops
        return {
            "chain_id": chain.chain_id,
            "cwe_id": chain.cwe_id,
            "pattern_id": chain.pattern_id,
            "severity": chain.severity,
            "hop_count": chain.hop_count,
            "edge_kinds": list(chain.edge_kinds),
            "files": list(chain.files),
            "guards_along_chain": list(chain.guards_along_chain),
            "hops": hop_packets,
            "taint_connected": taint_connected,
            "sanitized_hops": sanitized_hops,
            "auth_guard_count": auth_guard_count,
            "truncated": truncated,
        }

    async def disambiguate_with_lsp(
        self, intelligence: Any, symbol_name: str, file_path: str
    ) -> list[dict[str, Any]]:
        if intelligence is None:
            return []
        nav = await intelligence.symbol_nav("goto_definition", symbol_name, file_path=file_path)
        results = list(nav.get("results") or ()) if isinstance(nav, dict) else []
        if not results:
            return []
        src_ids = self._resolve_root_symbols(symbol_name, file_path)
        for item in results[:4]:
            dst_file = _normalize_rel(item.get("file_path"))
            dst_line = int(item.get("line_start") or 0)
            if not dst_file or not dst_line:
                continue
            dst_node = self._enclosing_symbol(dst_file, dst_line)
            if dst_node and src_ids:
                self._add_edge(
                    SupergraphEdge(
                        src_id=src_ids[0],
                        dst_id=dst_node.symbol_id,
                        edge_kind="direct",
                        line=dst_line,
                        confidence=0.98,
                        detail="lsp_disambiguated",
                    )
                )
        return results


def _merge_llm_summary(
    base: CompositionalSummaryRecord, llm_out: Mapping[str, Any]
) -> CompositionalSummaryRecord:
    return CompositionalSummaryRecord(
        symbol_key=base.symbol_key,
        file_path=base.file_path,
        line_start=base.line_start,
        line_end=base.line_end,
        signature=base.signature,
        content_sha256=base.content_sha256,
        callee_summary_sha256=base.callee_summary_sha256,
        tainted_params_to_sink=sorted(
            set(base.tainted_params_to_sink)
            | {str(x) for x in (llm_out.get("tainted_params_to_sink") or ())}
        ),
        tainted_params_to_return=sorted(
            set(base.tainted_params_to_return)
            | {str(x) for x in (llm_out.get("tainted_params_to_return") or ())}
        ),
        sanitizers=list(
            dict.fromkeys([*base.sanitizers, *(str(x) for x in (llm_out.get("sanitizers") or ()))])
        )[:10],
        auth_checks=list(
            dict.fromkeys(
                [*base.auth_checks, *(str(x) for x in (llm_out.get("auth_checks") or ()))]
            )
        )[:10],
        sinks_reached=list(
            dict.fromkeys(
                [*base.sinks_reached, *(str(x) for x in (llm_out.get("sinks_reached") or ()))]
            )
        )[:12],
        tier="llm",
        is_ambiguous_bridge=base.is_ambiguous_bridge,
    )


def _analyze_python_param_flow(
    raw_body: str, params: list[str], sinks_reached: list[str]
) -> tuple[list[str], list[str]]:
    import textwrap

    dedented = textwrap.dedent(raw_body)
    try:
        tree = ast.parse(dedented)
    except SyntaxError:
        t_sink = [
            p for p in params if sinks_reached and re.search(rf"\b{re.escape(p)}\b", raw_body)
        ]
        t_ret = [p for p in params if re.search(rf"\breturn\b[^\n]*\b{re.escape(p)}\b", raw_body)]
        return t_sink, t_ret

    tainted_vars: dict[str, set[str]] = {p: {p} for p in params}
    to_sink: set[str] = set()
    to_ret: set[str] = set()

    def expr_origins(node: ast.AST | None) -> set[str]:
        if node is None:
            return set()
        origins: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in tainted_vars:
                origins.update(tainted_vars[sub.id])
        return origins

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            rhs = expr_origins(node.value)
            if rhs:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        tainted_vars.setdefault(tgt.id, set()).update(rhs)
        elif isinstance(node, ast.Return):
            to_ret.update(expr_origins(node.value))
        elif isinstance(node, ast.Call):
            origins = set()
            for arg in node.args:
                origins.update(expr_origins(arg))
            for kw in node.keywords:
                if kw.arg != "shell":
                    origins.update(expr_origins(kw.value))
            if origins and sinks_reached:
                to_sink.update(origins)

    return sorted(to_sink), sorted(to_ret)


__all__ = [
    "GENERIC_UTILITY_NAMES",
    "CallSupergraph",
    "CompositionalSummaryRecord",
    "EdgeKind",
    "SupergraphEdge",
    "TracedCallChain",
]
