"""Data models, language constants, and defense-classification helpers for AST context."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

_PY_SUFFIXES = frozenset({".py"})
_JS_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs"})
_TS_SUFFIXES = frozenset({".ts"})
_TSX_SUFFIXES = frozenset({".tsx"})
_GO_SUFFIXES = frozenset({".go"})
_JAVA_SUFFIXES = frozenset({".java"})

_GENERIC_CALLER_NAMES = frozenset(
    {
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
        "main",
        "init",
        "call",
        "exec",
        "eval",
        "open",
        "read",
        "send",
        "load",
        "save",
        "find",
        "query",
        "filter",
        "update",
        "create",
        "delete",
        "remove",
        "handle",
        "handler",
        "default",
        "format",
        "parse",
        "check",
        "close",
        "start",
        "stop",
        "index",
        "write",
        "print",
        "next",
        "then",
        "catch",
    }
)

_AUTH_NAME_RE = re.compile(
    r"(?:^|_)(?:require|verify|check|ensure|assert|enforce|validate|get_current|has|is)"
    r"_(?:auth|authenticated|user|admin|role|roles|perm|permission|permissions|scope|tenant|owner|ownership|session|jwt|token|api_key)"
    r"|(?:require|verify|check|ensure|authenticate|authorize)(?:auth|authenticated|user|admin|role|roles|perm|permission|scope|tenant|owner|ownership|session|jwt|token|apikey)"
    r"|auth(?:middleware|guard|required)"
    r"|login_required|permission_required|roles_required|jwt_required|is_authenticated|is_admin|current_user|get_current_user",
    re.I,
)
_TENANT_OR_AUTHZ_NAME_RE = re.compile(
    r"tenant|owner|ownership|admin|role|roles|perm|permission|scope|policy|rbac|acl|preauthorize|secured|rolesallowed",
    re.I,
)
_ALLOWLIST_NAME_RE = re.compile(
    r"allow(?:ed)?_?(?:hosts?|domains?|origins?|urls?)|host_?allowlist|whitelist|validate_?host|is_?allowed_?host|check_?host|verify_?host|safe_?url",
    re.I,
)
_BLOCKLIST_NAME_RE = re.compile(
    r"(?:block(?:ed|list)?|deny(?:list)?|disallow(?:ed)?|unallowed|blacklist|forbidden|banned)",
    re.I,
)
_PATH_GUARD_NAME_RE = re.compile(
    r"is_relative_to|commonpath|safe_join|secure_filename|validate_?path|is_?safe_?path|resolve_?safe_?path|check_?path",
    re.I,
)
_PY_ROUTE_METHODS = frozenset(
    {"route", "get", "post", "put", "patch", "delete", "head", "options", "websocket", "api_route"}
)
_PY_AUTH_DECORATORS = frozenset(
    {"login_required", "permission_required", "roles_required", "jwt_required", "requires_auth"}
)
_PY_SQL_METHODS = frozenset({"execute", "executemany", "executescript", "raw"})
_PY_ORM_METHODS = frozenset({"filter", "filter_by", "get", "where", "select_from"})
_PY_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_output", "check_call"})
_PY_COERCION_FUNCS = frozenset({"int", "float", "UUID"})

_JS_ROUTE_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "all", "route"}
)
_JS_SQL_METHODS = frozenset({"query", "execute", "prepare", "raw"})
_JS_SAFE_PROC_FUNCS = frozenset({"execFile", "execFileSync", "spawn", "spawnSync"})
_JS_UNSAFE_PROC_FUNCS = frozenset({"exec", "execSync", "eval"})
_JS_COERCION_FUNCS = frozenset({"Number", "parseInt", "parseFloat"})
_JS_ORM_METHODS = frozenset(
    {"findUnique", "findFirst", "findMany", "create", "update", "delete", "upsert"}
)

_GO_ROUTE_METHODS = frozenset(
    {
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "HEAD",
        "OPTIONS",
        "Get",
        "Post",
        "Put",
        "Patch",
        "Delete",
        "Head",
        "Options",
        "Any",
        "Handle",
        "HandleFunc",
    }
)
_GO_SQL_METHODS = frozenset(
    {"Query", "QueryRow", "Exec", "Prepare", "QueryContext", "QueryRowContext", "ExecContext"}
)
_GO_COERCION_FUNCS = frozenset({"Atoi", "ParseInt", "ParseUint", "ParseFloat"})

_JAVA_ROUTE_ANNOTATIONS = frozenset(
    {
        "GetMapping",
        "PostMapping",
        "PutMapping",
        "DeleteMapping",
        "PatchMapping",
        "RequestMapping",
    }
)
_JAVA_AUTH_ANNOTATIONS = frozenset({"PreAuthorize", "Secured", "RolesAllowed"})
_JAVA_SQL_METHODS = frozenset({"prepareStatement", "prepareCall", "createNativeQuery"})
_JAVA_COERCION_FUNCS = frozenset({"parseInt", "parseLong", "parseDouble", "fromString"})

_SHELL_BINARIES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "ash",
        "csh",
        "tcsh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)
_INTERPRETER_BIN_RE = re.compile(
    r"^(?:python(?:\d+(?:\.\d+)*)?|pypy\d*|node|nodejs|deno|bun|perl|ruby|php(?:\d+(?:\.\d+)*)?|lua|g?awk|mawk)(?:\.exe)?$",
    re.I,
)
_WRAPPER_BINARIES = frozenset(
    {"env", "sudo", "doas", "nohup", "timeout", "xargs", "nice", "strace"}
)
_INLINE_SHELL_FLAG_RE = re.compile(
    r"^(?:-[a-z]*c[a-z]*|/c|-(?:command|encodedcommand|enc))$", re.I
)
_INLINE_INTERP_FLAG_RE = re.compile(r"^(?:-[a-z]*c|-e|-r|--eval|--exec)$", re.I)
_NEXT_ROUTE_RE = re.compile(
    r"(?:^|/)(?:app/(?:.*/)?route\.[cm]?[jt]sx?$|pages/api/.*\.[cm]?[jt]sx?$)"
)
_NEXT_HTTP_HANDLERS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_SQL_PLACEHOLDER_RE = re.compile(r"(?:\$\d+|\?|%s|:[A-Za-z_]\w*|%\([A-Za-z_]\w*\)s)")
_JPA_NAMED_OR_POS_RE = re.compile(r"(?::[A-Za-z_]\w*|\?\d+)")

# Defense tags genuinely neutralizing each vulnerability class.
_VULN_NEUTRALIZING_DEFENSES: tuple[tuple[tuple[str, ...], frozenset[str]], ...] = (
    (
        ("sql_injection", "sqli", "cwe-89", "sql injection", "sql"),
        frozenset({"parameterized_sql", "constant_only_input"}),
    ),
    (
        (
            "command_injection",
            "os command",
            "cmd_injection",
            "cwe-78",
            "rce",
            "command execution",
            "subprocess",
        ),
        frozenset({"safe_subprocess_list", "constant_only_input"}),
    ),
    (
        ("path_traversal", "directory traversal", "path traversal", "lfi", "cwe-22"),
        frozenset({"path_containment", "constant_only_input"}),
    ),
    (
        ("ssrf", "server-side request", "cwe-918"),
        frozenset({"ssrf_allowlist", "constant_only_input"}),
    ),
    (
        (
            "idor",
            "bola",
            "auth_bypass",
            "broken access",
            "missing auth",
            "unauthenticated",
            "unauthorized",
            "privilege",
            "cwe-639",
            "cwe-862",
            "cwe-863",
            "cwe-306",
            "cwe-287",
        ),
        frozenset({"upstream_auth_guard"}),
    ),
)

_IDOR_TERMS = ("idor", "bola", "cwe-639")


@dataclass(frozen=True)
class AstGuardInfo:
    """Structured AST-derived entrypoint, guard, or sink-safety fact."""

    kind: str
    symbol: str
    file_path: str
    line: int
    detail: str

    def format_evidence(self) -> str:
        return f"{self.file_path}:{self.line} [{self.kind}] {self.detail[:140]}"


@dataclass
class AstEnrichment:
    """Cross-file AST enrichment for a target file or sink line range."""

    entrypoints: list[AstGuardInfo] = field(default_factory=list)
    guards: list[AstGuardInfo] = field(default_factory=list)
    sink_safety: list[str] = field(default_factory=list)
    hops_traced: int = 0
    summary_lines: list[str] = field(default_factory=list)


@dataclass
class _CallSite:
    name: str
    line: int
    const_arg_indices: tuple[int, ...] = ()
    has_multiple_args: bool = False
    arg_count: int = 0
    is_callback_ref: bool = False


@dataclass
class _FunctionInfo:
    name: str
    file_path: str
    start_line: int
    end_line: int
    params: list[str] = field(default_factory=list)
    is_entrypoint: bool = False
    entrypoints: list[AstGuardInfo] = field(default_factory=list)
    guards: list[AstGuardInfo] = field(default_factory=list)
    sink_defenses: list[AstGuardInfo] = field(default_factory=list)
    unsafe_sinks: list[AstGuardInfo] = field(default_factory=list)
    calls: list[_CallSite] = field(default_factory=list)
    sql_param_wrapper_lines: dict[int, tuple[str, int]] = field(default_factory=dict)


@dataclass
class FileAstInfo:
    """Extracted AST facts for a single source file."""

    rel_path: str
    language: str
    functions: list[_FunctionInfo] = field(default_factory=list)
    entrypoints: list[AstGuardInfo] = field(default_factory=list)
    guards: list[AstGuardInfo] = field(default_factory=list)
    middleware: list[AstGuardInfo] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)


def _normalize_rel(path: str) -> str:
    return path.replace("\\", "/").removeprefix("/workspace/").lstrip("./")


def _detect_language(rel_path: str) -> str:
    suffix = PurePosixPath(rel_path).suffix.lower()
    if suffix in _PY_SUFFIXES:
        return "python"
    if suffix in _TSX_SUFFIXES:
        return "tsx"
    if suffix in _TS_SUFFIXES:
        return "typescript"
    if suffix in _JS_SUFFIXES:
        return "javascript"
    if suffix in _GO_SUFFIXES:
        return "go"
    if suffix in _JAVA_SUFFIXES:
        return "java"
    return "unknown"


def _is_auth_symbol(name: str) -> bool:
    return bool(_AUTH_NAME_RE.search(name))


def _is_tenant_or_authz_symbol(name: str) -> bool:
    return bool(_TENANT_OR_AUTHZ_NAME_RE.search(name))


def _is_allowlist_name(name: str) -> bool:
    return bool(_ALLOWLIST_NAME_RE.search(name)) and not bool(_BLOCKLIST_NAME_RE.search(name))


def _classify_subprocess_argv(cmd_val: str | None, arg_vals: list[str | None]) -> str | None:
    """Return ``unsafe_subprocess``, ``safe_subprocess_list``, or ``None`` (uncertain/dynamic)."""
    if not cmd_val:
        return None
    bin_name = PurePosixPath(cmd_val.replace("\\", "/")).name.lower()
    if not bin_name:
        return None
    if bin_name in _SHELL_BINARIES:
        if any(a is not None and _INLINE_SHELL_FLAG_RE.match(a.strip()) for a in arg_vals):
            return "unsafe_subprocess"
        return None
    if _INTERPRETER_BIN_RE.match(bin_name):
        if any(a is not None and _INLINE_INTERP_FLAG_RE.match(a.strip()) for a in arg_vals):
            return "unsafe_subprocess"
        return None
    if bin_name in _WRAPPER_BINARIES:
        return None
    return "safe_subprocess_list"


def _is_path_guard_name(name: str) -> bool:
    return bool(_PATH_GUARD_NAME_RE.search(name))


def _tail_ident(text: str) -> str:
    cleaned = text.strip().rstrip("()")
    if "." in cleaned:
        return cleaned.rsplit(".", 1)[-1]
    return cleaned


def _dedupe_guards(items: list[AstGuardInfo]) -> list[AstGuardInfo]:
    seen: set[tuple[str, str, str, int]] = set()
    out: list[AstGuardInfo] = []
    for item in items:
        key = (item.kind, item.symbol, item.file_path, item.line)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _truncate_lines(lines: list[str], max_chars: int) -> list[str]:
    if max_chars <= 0:
        return []
    out: list[str] = []
    used = 0
    for line in lines:
        cost = len(line) + (1 if out else 0)
        if used + cost > max_chars:
            remaining = max_chars - used - (1 if out else 0)
            if remaining > 12:
                out.append(line[: remaining - 3].rstrip() + "...")
            break
        out.append(line)
        used += cost
    return out


def _classify_vuln_neutralizers(vulnerability_type: str | None) -> tuple[frozenset[str], bool]:
    key = (vulnerability_type or "").strip().lower().replace("-", "_")
    if not key:
        return frozenset(), False
    normalized = key.replace("_", " ")
    is_idor = any(term in key or term in normalized for term in _IDOR_TERMS)
    for terms, defenses in _VULN_NEUTRALIZING_DEFENSES:
        if any(term in key or term in normalized for term in terms):
            return defenses, is_idor
    return frozenset(), False


def matching_defenses_for_vuln(
    vulnerability_type: str | None,
    guards: list[AstGuardInfo],
    sink_safety: list[str] | None = None,
) -> list[AstGuardInfo]:
    """Return AST defenses that genuinely neutralize ``vulnerability_type``.

    Auth guards (e.g. ``Depends(require_tenant)``) never neutralize injection,
    SSRF, command execution, or path traversal findings. For IDOR, only
    tenant/ownership/authz guards count as neutralizing; generic login checks do not.
    """
    allowed, is_idor = _classify_vuln_neutralizers(vulnerability_type)
    if not allowed:
        return []
    safety_set = set(sink_safety) if sink_safety is not None else None
    matched: list[AstGuardInfo] = []
    for guard in guards:
        if guard.kind not in allowed:
            continue
        if safety_set is not None and guard.kind not in safety_set:
            continue
        if guard.kind == "upstream_auth_guard" and is_idor:
            if not _is_tenant_or_authz_symbol(f"{guard.symbol} {guard.detail}"):
                continue
        matched.append(guard)
    return _dedupe_guards(matched)
