"""Deterministic multi-language AST context analyzer for cross-file taint and guard enrichment.

Uses Python stdlib ``ast`` for ``.py`` and ``tree_sitter_language_pack`` for
TypeScript/JavaScript, Go, and Java with clean fallback when a grammar is unavailable.
"""

from __future__ import annotations

import ast
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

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


_PARSER_CACHE: dict[str, Any] = {}


def _get_ts_parser(language: str) -> Any | None:
    if language in _PARSER_CACHE:
        return _PARSER_CACHE[language]
    try:
        from tree_sitter_language_pack import get_parser

        parser = get_parser(language)  # type: ignore[arg-type]
    except Exception:
        parser = None
    _PARSER_CACHE[language] = parser
    return parser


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


# ---------------------------------------------------------------------------
# Python AST extraction
# ---------------------------------------------------------------------------


def _py_call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _py_dotted_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_is_const_expr(node: ast.expr, const_vars: set[str]) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return node.id in const_vars
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_py_is_const_expr(elt, const_vars) for elt in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_is_const_expr(node.left, const_vars) and _py_is_const_expr(
            node.right, const_vars
        )
    return False


def _py_unwrap_sql_expr(node: ast.expr) -> ast.expr:
    if isinstance(node, ast.Call) and _py_call_name(node.func) == "text" and node.args:
        return node.args[0]
    return node


def _py_const_string_value(node: ast.expr, const_str_map: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return const_str_map.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _py_const_string_value(node.left, const_str_map)
        right = _py_const_string_value(node.right, const_str_map)
        if left is not None and right is not None:
            return left + right
    return None


def _py_is_shell_list_cmd(arg: ast.expr) -> bool:
    if not isinstance(arg, (ast.List, ast.Tuple)) or len(arg.elts) < 2:
        return False
    first, second = arg.elts[0], arg.elts[1]
    if (
        isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and isinstance(second, ast.Constant)
        and isinstance(second.value, str)
    ):
        return PurePosixPath(
            first.value
        ).name.lower() in _SHELL_BINARIES and second.value.lower() in {
            "-c",
            "/c",
        }
    return False


def _ts_is_shell_array_cmd(cmd_node: Any, args_node: Any) -> bool:
    cmd = PurePosixPath(_node_text(cmd_node).strip("'\"`")).name.lower()
    if cmd not in _SHELL_BINARIES or args_node is None or args_node.type != "array":
        return False
    elts = list(args_node.named_children)
    if not elts:
        return False
    return _node_text(elts[0]).strip("'\"`").lower() in {"-c", "/c"}


def _py_is_dynamic_sql(node: ast.expr, const_vars: set[str]) -> bool:
    unwrapped = _py_unwrap_sql_expr(node)
    if isinstance(unwrapped, ast.JoinedStr):
        return True
    if isinstance(unwrapped, ast.BinOp) and isinstance(unwrapped.op, (ast.Add, ast.Mod)):
        return not (
            _py_is_const_expr(unwrapped.left, const_vars)
            and _py_is_const_expr(unwrapped.right, const_vars)
        )
    if (
        isinstance(unwrapped, ast.Call)
        and isinstance(unwrapped.func, ast.Attribute)
        and unwrapped.func.attr == "format"
    ):
        return True
    return False


def _py_decorator_extract(
    dec: ast.expr,
    fn_name: str,
    rel_path: str,
) -> tuple[AstGuardInfo | None, AstGuardInfo | None]:
    call_target = dec.func if isinstance(dec, ast.Call) else dec
    dotted = _py_dotted_name(call_target)
    tail = _tail_ident(dotted)
    line = dec.lineno
    if tail in _PY_ROUTE_METHODS and isinstance(dec, ast.Call):
        route_path = ""
        if (
            dec.args
            and isinstance(dec.args[0], ast.Constant)
            and isinstance(dec.args[0].value, str)
        ):
            route_path = dec.args[0].value
        ep = AstGuardInfo(
            kind="entrypoint",
            symbol=fn_name,
            file_path=rel_path,
            line=line,
            detail=f"@{dotted}({route_path!r})" if route_path else f"@{dotted}(...)",
        )
        # Also inspect decorator kwargs like dependencies=[Depends(require_admin)].
        guard = None
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "dependencies":
                    for sub in ast.walk(kw.value):
                        if (
                            isinstance(sub, ast.Call)
                            and _py_call_name(sub.func) == "Depends"
                            and sub.args
                        ):
                            dep_name = _py_dotted_name(sub.args[0]) or ast.unparse(sub.args[0])
                            if _is_auth_symbol(dep_name):
                                guard = AstGuardInfo(
                                    kind="upstream_auth_guard",
                                    symbol=_tail_ident(dep_name),
                                    file_path=rel_path,
                                    line=sub.lineno,
                                    detail=f"Depends({dep_name})",
                                )
                                break
        return ep, guard
    if tail in _PY_AUTH_DECORATORS or _is_auth_symbol(tail):
        return None, AstGuardInfo(
            kind="upstream_auth_guard",
            symbol=tail,
            file_path=rel_path,
            line=line,
            detail=f"@{dotted}",
        )
    return None, None


def _py_extract_depends_guards(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, rel_path: str
) -> list[AstGuardInfo]:
    guards: list[AstGuardInfo] = []
    defaults = [d for d in (*fn_node.args.defaults, *fn_node.args.kw_defaults) if d is not None]
    for default in defaults:
        if (
            isinstance(default, ast.Call)
            and _py_call_name(default.func) == "Depends"
            and default.args
        ):
            dep = _py_dotted_name(default.args[0])
            if not dep:
                continue
            if _is_auth_symbol(dep):
                guards.append(
                    AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol=_tail_ident(dep),
                        file_path=rel_path,
                        line=default.lineno,
                        detail=f"Depends({dep})",
                    )
                )
    return guards


def _py_inspect_function(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_path: str,
    prefix: str = "",
) -> _FunctionInfo:
    fn_name = f"{prefix}{fn_node.name}" if prefix else fn_node.name
    params = [
        a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs)
    ]
    param_set = set(params)
    info = _FunctionInfo(
        name=fn_node.name,
        file_path=rel_path,
        start_line=min(
            [fn_node.lineno, *(d.lineno for d in fn_node.decorator_list)],
        ),
        end_line=fn_node.end_lineno or fn_node.lineno,
        params=params,
    )

    for dec in fn_node.decorator_list:
        ep, guard = _py_decorator_extract(dec, fn_name, rel_path)
        if ep is not None:
            info.is_entrypoint = True
            info.entrypoints.append(ep)
        if guard is not None:
            info.guards.append(guard)
    info.guards.extend(_py_extract_depends_guards(fn_node, rel_path))

    # Track local constant variables and dynamic SQL variables in statement order.
    const_vars: set[str] = set()
    const_str_map: dict[str, str] = {}
    dynamic_sql_vars: set[str] = set()
    has_resolve = False

    def _discard_target(tgt: ast.AST) -> None:
        if isinstance(tgt, ast.Name):
            const_vars.discard(tgt.id)
            const_str_map.pop(tgt.id, None)
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            for elt in tgt.elts:
                _discard_target(elt)

    def _apply_assign_value(targets: list[ast.expr], value: ast.expr) -> None:
        if _py_is_const_expr(value, const_vars):
            val = _py_const_string_value(value, const_str_map)
            for tgt in targets:
                if isinstance(tgt, ast.Name):
                    const_vars.add(tgt.id)
                    dynamic_sql_vars.discard(tgt.id)
                    if val is not None:
                        const_str_map[tgt.id] = val
                    else:
                        const_str_map.pop(tgt.id, None)
                else:
                    _discard_target(tgt)
        else:
            is_dyn = _py_is_dynamic_sql(value, const_vars)
            for tgt in targets:
                _discard_target(tgt)
                if is_dyn and isinstance(tgt, ast.Name):
                    dynamic_sql_vars.add(tgt.id)

    def _visit(node: ast.AST) -> None:
        nonlocal has_resolve
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node is not fn_node
        ):
            return
        if isinstance(node, ast.Assign):
            _apply_assign_value(node.targets, node.value)
        elif isinstance(node, ast.AnnAssign):
            if node.value is None:
                _discard_target(node.target)
            else:
                _apply_assign_value([node.target], node.value)
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                tname = node.target.id
                if tname in const_vars and _py_is_const_expr(node.value, const_vars):
                    if isinstance(node.op, ast.Add) and tname in const_str_map:
                        rhs_val = _py_const_string_value(node.value, const_str_map)
                        if rhs_val is not None:
                            const_str_map[tname] = const_str_map[tname] + rhs_val
                        else:
                            const_str_map.pop(tname, None)
                    else:
                        const_str_map.pop(tname, None)
                else:
                    const_vars.discard(tname)
                    const_str_map.pop(tname, None)
                    if isinstance(node.op, (ast.Add, ast.Mod)) or _py_is_dynamic_sql(
                        node.value, const_vars
                    ):
                        dynamic_sql_vars.add(tname)
            else:
                _discard_target(node.target)
        elif isinstance(node, ast.If):
            test_src = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
            low = test_src.lower()
            if re.search(
                r"\bnot\s+(?:current_user|user|is_admin|is_authenticated|has_role|authorized|allowed)\b",
                low,
            ) or re.search(r"\b(?:user|current_user)\.(?:is_admin|role|tenant_id)\b", low):
                info.guards.append(
                    AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol="if_auth_check",
                        file_path=rel_path,
                        line=node.lineno,
                        detail=f"if {test_src[:100]}",
                    )
                )
            if (
                "is_relative_to" in low
                or "commonpath" in low
                or (has_resolve and "startswith" in low)
            ):
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="path_containment",
                        symbol="path_guard",
                        file_path=rel_path,
                        line=node.lineno,
                        detail=f"if {test_src[:100]}",
                    )
                )
            is_literal_substr_in = (
                isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Constant)
                and isinstance(node.test.left.value, str)
                and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.test.ops)
            )
            if _is_allowlist_name(test_src) and not is_literal_substr_in:
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="ssrf_allowlist",
                        symbol="host_allowlist",
                        file_path=rel_path,
                        line=node.lineno,
                        detail=f"if {test_src[:100]}",
                    )
                )
        elif isinstance(node, ast.Call):
            dotted = _py_dotted_name(node.func)
            name = _py_call_name(node.func)
            if name in {"resolve", "realpath"}:
                has_resolve = True
            if name == "is_relative_to" or dotted.endswith("commonpath"):
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="path_containment",
                        symbol=name or dotted,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if _is_allowlist_name(name) or _is_allowlist_name(dotted):
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="ssrf_allowlist",
                        symbol=name or dotted,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if _is_path_guard_name(name) and name not in {"is_relative_to", "commonpath"}:
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="path_containment",
                        symbol=name,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if name in _PY_COERCION_FUNCS and node.args:
                info.sink_defenses.append(
                    AstGuardInfo(
                        kind="typed_coercion",
                        symbol=name,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:100],
                    )
                )
            # Parameterized SQL & dynamic SQL detection.
            if name in _PY_SQL_METHODS and node.args:
                raw_sql = node.args[0]
                sql_expr = _py_unwrap_sql_expr(raw_sql)
                sql_const = _py_const_string_value(sql_expr, const_str_map)
                is_dyn = _py_is_dynamic_sql(raw_sql, const_vars) or (
                    isinstance(sql_expr, ast.Name) and sql_expr.id in dynamic_sql_vars
                )
                has_params = len(node.args) >= 2 or any(
                    kw.arg in {"params", "parameters"} for kw in node.keywords
                )
                if is_dyn:
                    info.unsafe_sinks.append(
                        AstGuardInfo(
                            kind="unsafe_sql_sink",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=ast.unparse(node)[:120],
                        )
                    )
                elif sql_const is not None and not has_params:
                    info.sink_defenses.append(
                        AstGuardInfo(
                            kind="constant_only_input",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=f"constant SQL literal in {dotted or name}",
                        )
                    )
                    info.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=f"constant SQL in {dotted or name}",
                        )
                    )
                elif sql_const is not None and has_params:
                    info.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=ast.unparse(node)[:120],
                        )
                    )
                elif isinstance(sql_expr, ast.Name) and sql_expr.id in param_set and has_params:
                    info.sql_param_wrapper_lines[node.lineno] = (
                        dotted or name,
                        params.index(sql_expr.id),
                    )
            elif name in _PY_ORM_METHODS and isinstance(node.func, ast.Attribute):
                recv = _py_dotted_name(node.func.value).lower()
                if any(
                    tok in recv
                    for tok in ("query", "objects", "select", "stmt", "session", "model")
                ):
                    if not any(_py_is_dynamic_sql(a, const_vars) for a in node.args):
                        info.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted or name,
                                file_path=rel_path,
                                line=node.lineno,
                                detail=f"ORM {dotted or name}(...)",
                            )
                        )
            # Subprocess safety.
            if name in _PY_SUBPROCESS_FUNCS and ("subprocess" in dotted or name == "Popen"):
                shell_true = any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and bool(kw.value.value)
                    for kw in node.keywords
                )
                shell_unknown = any(
                    kw.arg == "shell" and not isinstance(kw.value, ast.Constant)
                    for kw in node.keywords
                )
                if shell_true:
                    info.unsafe_sinks.append(
                        AstGuardInfo(
                            kind="unsafe_subprocess",
                            symbol=dotted or name,
                            file_path=rel_path,
                            line=node.lineno,
                            detail=ast.unparse(node)[:120],
                        )
                    )
                elif (
                    not shell_unknown
                    and node.args
                    and isinstance(node.args[0], (ast.List, ast.Tuple))
                ):
                    elts = node.args[0].elts
                    cmd_val = _py_const_string_value(elts[0], const_str_map) if elts else None
                    arg_vals = [_py_const_string_value(elt, const_str_map) for elt in elts[1:]]
                    verdict = _classify_subprocess_argv(cmd_val, arg_vals)
                    if verdict == "unsafe_subprocess":
                        info.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_subprocess",
                                symbol=dotted or name,
                                file_path=rel_path,
                                line=node.lineno,
                                detail=ast.unparse(node)[:120],
                            )
                        )
                    elif verdict == "safe_subprocess_list":
                        info.sink_defenses.append(
                            AstGuardInfo(
                                kind="safe_subprocess_list",
                                symbol=dotted or name,
                                file_path=rel_path,
                                line=node.lineno,
                                detail=f"{dotted or name}([...], shell=False)",
                            )
                        )
                        if all(_py_is_const_expr(elt, const_vars) for elt in elts):
                            info.sink_defenses.append(
                                AstGuardInfo(
                                    kind="constant_only_input",
                                    symbol=dotted or name,
                                    file_path=rel_path,
                                    line=node.lineno,
                                    detail=f"constant command args in {dotted or name}",
                                )
                            )
            if dotted in {"os.system", "os.popen"}:
                info.unsafe_sinks.append(
                    AstGuardInfo(
                        kind="unsafe_subprocess",
                        symbol=dotted,
                        file_path=rel_path,
                        line=node.lineno,
                        detail=ast.unparse(node)[:120],
                    )
                )
            if name and name not in _PY_COERCION_FUNCS and name not in {"Depends", "text"}:
                const_indices = tuple(
                    idx
                    for idx, arg in enumerate(node.args)
                    if _py_is_const_expr(_py_unwrap_sql_expr(arg), const_vars)
                )
                info.calls.append(
                    _CallSite(
                        name=name,
                        line=node.lineno,
                        const_arg_indices=const_indices,
                        has_multiple_args=len(node.args) >= 2,
                        arg_count=len(node.args),
                    )
                )
        for child in ast.iter_child_nodes(node):
            _visit(child)

    for stmt in fn_node.body:
        _visit(stmt)
    info.guards = _dedupe_guards(info.guards)
    info.sink_defenses = _dedupe_guards(info.sink_defenses)
    info.unsafe_sinks = _dedupe_guards(info.unsafe_sinks)
    return info


def _extract_python_ast_info(rel_path: str, text: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language="python")
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return info

    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            info.imports.append(("." * node.level) + node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                info.imports.append(alias.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = _py_inspect_function(node, rel_path)
            info.functions.append(fn)
            info.entrypoints.extend(fn.entrypoints)
            info.guards.extend(fn.guards)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn = _py_inspect_function(item, rel_path, prefix=f"{node.name}.")
                    info.functions.append(fn)
                    info.entrypoints.extend(fn.entrypoints)
                    info.guards.extend(fn.guards)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            # Django path("route/", views.handler) / re_path(...)
            call = node.value
            if _py_call_name(call.func) in {"path", "re_path"} and len(call.args) >= 2:
                target = _tail_ident(_py_dotted_name(call.args[1]))
                if target:
                    ep = AstGuardInfo(
                        kind="entrypoint",
                        symbol=target,
                        file_path=rel_path,
                        line=call.lineno,
                        detail=ast.unparse(call)[:120],
                    )
                    info.entrypoints.append(ep)
        elif isinstance(node, ast.Assign):
            # Django urlpatterns = [path("...", view_fn)]
            for sub in ast.walk(node.value):
                if (
                    isinstance(sub, ast.Call)
                    and _py_call_name(sub.func) in {"path", "re_path"}
                    and len(sub.args) >= 2
                ):
                    target = _tail_ident(_py_dotted_name(sub.args[1]))
                    if target:
                        ep = AstGuardInfo(
                            kind="entrypoint",
                            symbol=target,
                            file_path=rel_path,
                            line=sub.lineno,
                            detail=ast.unparse(sub)[:120],
                        )
                        info.entrypoints.append(ep)
                        # Record callback registration on a synthetic module-level function.
                        info.functions.append(
                            _FunctionInfo(
                                name=f"<url:{sub.lineno}>",
                                file_path=rel_path,
                                start_line=sub.lineno,
                                end_line=sub.end_lineno or sub.lineno,
                                is_entrypoint=True,
                                entrypoints=[ep],
                                calls=[
                                    _CallSite(name=target, line=sub.lineno, is_callback_ref=True)
                                ],
                            )
                        )
    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    return info


# ---------------------------------------------------------------------------
# Tree-sitter helpers for TypeScript/JavaScript, Go, Java
# ---------------------------------------------------------------------------


def _node_text(node: Any) -> str:
    return node.text.decode("utf-8", errors="replace") if node.text is not None else ""


def _node_line(node: Any) -> int:
    return int(node.start_point[0]) + 1


def _node_end_line(node: Any) -> int:
    return int(node.end_point[0]) + 1


def _walk_ts(node: Any):
    yield node
    for child in node.children:
        yield from _walk_ts(child)


def _ts_call_callee(call_node: Any) -> tuple[str, str]:
    fn = call_node.child_by_field_name("function")
    if fn is None:
        return "", ""
    dotted = _node_text(fn).strip()
    if fn.type in {"member_expression", "selector_expression"}:
        prop = fn.child_by_field_name("property") or fn.child_by_field_name("field")
        return dotted, _node_text(prop) if prop is not None else _tail_ident(dotted)
    if fn.type in {"identifier", "property_identifier", "field_identifier"}:
        return dotted, dotted
    return dotted, _tail_ident(dotted)


def _ts_args(call_node: Any) -> list[Any]:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return list(args_node.named_children)


def _ts_is_const_string(node: Any, const_vars: set[str]) -> bool:
    if node.type in {
        "string",
        "interpreted_string_literal",
        "raw_string_literal",
        "string_literal",
    }:
        return True
    if node.type == "template_string":
        return not any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "identifier":
        return _node_text(node) in const_vars
    if node.type == "binary_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        return bool(
            left is not None
            and right is not None
            and _ts_is_const_string(left, const_vars)
            and _ts_is_const_string(right, const_vars)
        )
    return False


def _ts_const_string_value(node: Any, const_str_map: dict[str, str]) -> str | None:
    if node is None:
        return None
    if node.type in {
        "string",
        "interpreted_string_literal",
        "raw_string_literal",
        "string_literal",
    }:
        raw = _node_text(node)
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"', "`"}:
            return raw[1:-1]
        return raw.strip("'\"`")
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        raw = _node_text(node)
        return raw[1:-1] if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`" else raw
    if node.type == "identifier":
        return const_str_map.get(_node_text(node))
    if node.type == "binary_expression":
        left = _ts_const_string_value(node.child_by_field_name("left"), const_str_map)
        right = _ts_const_string_value(node.child_by_field_name("right"), const_str_map)
        if left is not None and right is not None:
            return left + right
    return None


def _ts_is_dynamic_sql(node: Any, const_vars: set[str]) -> bool:
    if node.type == "template_string":
        return any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "binary_expression":
        return not _ts_is_const_string(node, const_vars)
    if node.type == "call_expression":
        _, tail = _ts_call_callee(node)
        if tail in {"Sprintf", "concat", "format"}:
            return True
    return False


def _ts_apply_assignment(
    vname: str,
    val_node: Any,
    const_vars: set[str],
    const_str_map: dict[str, str],
    dyn_sql_vars: set[str],
    *,
    op: str = "=",
) -> None:
    """Update or invalidate constant-string tracking on Tree-sitter assignments."""
    if op == "+=":
        if vname in const_vars and _ts_is_const_string(val_node, const_vars):
            rhs_val = _ts_const_string_value(val_node, const_str_map)
            if rhs_val is not None and vname in const_str_map:
                const_str_map[vname] = const_str_map[vname] + rhs_val
            else:
                const_str_map.pop(vname, None)
        else:
            const_vars.discard(vname)
            const_str_map.pop(vname, None)
            dyn_sql_vars.add(vname)
    elif op in {"=", ":="}:
        if _ts_is_const_string(val_node, const_vars):
            const_vars.add(vname)
            dyn_sql_vars.discard(vname)
            sval = _ts_const_string_value(val_node, const_str_map)
            if sval is not None:
                const_str_map[vname] = sval
            else:
                const_str_map.pop(vname, None)
        else:
            const_vars.discard(vname)
            const_str_map.pop(vname, None)
            if _ts_is_dynamic_sql(val_node, const_vars):
                dyn_sql_vars.add(vname)
    else:
        const_vars.discard(vname)
        const_str_map.pop(vname, None)
        if _ts_is_dynamic_sql(val_node, const_vars):
            dyn_sql_vars.add(vname)


def _extract_js_ts_ast_info(rel_path: str, text: str, language: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language=language)
    parser = _get_ts_parser(language)
    if parser is None:
        return info
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    is_next_route = bool(_NEXT_ROUTE_RE.search(rel_path))

    # Extract imports and file/router-level middleware (.use(...)).
    for node in root.named_children:
        if node.type == "import_statement":
            src = node.child_by_field_name("source")
            if src is not None:
                info.imports.append(_node_text(src).strip("'\"`"))
        elif node.type == "expression_statement":
            expr = node.named_children[0] if node.named_children else None
            if expr is not None and expr.type == "call_expression":
                dotted, tail = _ts_call_callee(expr)
                if tail == "use":
                    for arg in _ts_args(expr):
                        arg_name = _tail_ident(_node_text(arg))
                        if _is_auth_symbol(arg_name):
                            info.middleware.append(
                                AstGuardInfo(
                                    kind="upstream_auth_guard",
                                    symbol=arg_name,
                                    file_path=rel_path,
                                    line=_node_line(arg),
                                    detail=f"{dotted}({_node_text(arg)[:80]})",
                                )
                            )

    def _inspect_body(
        fn_name: str,
        start_line: int,
        end_line: int,
        body_node: Any,
        params: list[str],
        extra_eps: list[AstGuardInfo] | None = None,
        extra_guards: list[AstGuardInfo] | None = None,
    ) -> _FunctionInfo:
        fn = _FunctionInfo(
            name=fn_name,
            file_path=rel_path,
            start_line=start_line,
            end_line=end_line,
            params=params,
            entrypoints=list(extra_eps or ()),
            guards=list(extra_guards or ()),
            is_entrypoint=bool(extra_eps),
        )
        const_vars: set[str] = set()
        const_str_map: dict[str, str] = {}
        dyn_sql_vars: set[str] = set()
        has_path_resolve = False

        for sub in _walk_ts(body_node):
            if sub.type == "variable_declarator":
                name_node = sub.child_by_field_name("name")
                val_node = sub.child_by_field_name("value")
                if (
                    name_node is not None
                    and val_node is not None
                    and name_node.type == "identifier"
                ):
                    _ts_apply_assignment(
                        _node_text(name_node),
                        val_node,
                        const_vars,
                        const_str_map,
                        dyn_sql_vars,
                        op="=",
                    )
            elif sub.type in {"assignment_expression", "augmented_assignment_expression"}:
                left = sub.child_by_field_name("left")
                right = sub.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier":
                    op_node = sub.child_by_field_name("operator")
                    op = _node_text(op_node) if op_node is not None else "="
                    _ts_apply_assignment(
                        _node_text(left),
                        right,
                        const_vars,
                        const_str_map,
                        dyn_sql_vars,
                        op=op,
                    )
            elif sub.type == "if_statement":
                cond = sub.child_by_field_name("condition")
                cond_text = _node_text(cond) if cond is not None else ""
                low = cond_text.lower()
                if "startswith" in low and (
                    has_path_resolve or "resolve(" in low or "normalize(" in low
                ):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="path_containment",
                            symbol="startsWith",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
                if _is_allowlist_name(cond_text) and not re.search(
                    r"\b(?:host|hostname|netloc)\s*\.\s*(?:includes|indexOf|startsWith|endsWith)\s*\(",
                    low,
                ):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="ssrf_allowlist",
                            symbol="host_allowlist",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
                if re.search(r"!\s*(?:req\.)?(?:user|session|isadmin|authenticated)\b", low):
                    fn.guards.append(
                        AstGuardInfo(
                            kind="upstream_auth_guard",
                            symbol="if_auth_check",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
            elif sub.type == "call_expression":
                dotted, tail = _ts_call_callee(sub)
                args = _ts_args(sub)
                line = _node_line(sub)
                if tail in {"resolve", "normalize"}:
                    has_path_resolve = True
                if tail in _JS_COERCION_FUNCS and args:
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="typed_coercion",
                            symbol=tail,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if _is_allowlist_name(tail) or _is_allowlist_name(dotted):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="ssrf_allowlist",
                            symbol=tail or dotted,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if _is_path_guard_name(tail):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="path_containment",
                            symbol=tail,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if tail in _JS_SQL_METHODS and args:
                    sql_arg = args[0]
                    is_dyn = _ts_is_dynamic_sql(sql_arg, const_vars) or (
                        sql_arg.type == "identifier" and _node_text(sql_arg) in dyn_sql_vars
                    )
                    is_const = _ts_is_const_string(sql_arg, const_vars)
                    has_params = len(args) >= 2
                    if is_dyn:
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_sql_sink",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const and (has_params or tail == "prepare"):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const and not has_params:
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="constant_only_input",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted or tail}",
                            )
                        )
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted or tail}",
                            )
                        )
                    elif (
                        sql_arg.type == "identifier"
                        and _node_text(sql_arg) in params
                        and has_params
                    ):
                        fn.sql_param_wrapper_lines[line] = (
                            dotted or tail,
                            params.index(_node_text(sql_arg)),
                        )
                elif tail in _JS_ORM_METHODS and (
                    "prisma" in dotted.lower() or "repo" in dotted.lower()
                ):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted or tail,
                            file_path=rel_path,
                            line=line,
                            detail=f"ORM {dotted or tail}(...)",
                        )
                    )
                elif tail in {"get", "all", "run"} and ".prepare(" in dotted:
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:120],
                        )
                    )
                elif tail in _JS_SAFE_PROC_FUNCS and args:
                    raw_sub = _node_text(sub)
                    has_shell_true = bool(re.search(r"\bshell\s*:\s*true\b", raw_sub))
                    has_shell_unknown = bool(re.search(r"\bshell\s*:(?!\s*false\b)", raw_sub))
                    has_array_args = len(args) >= 2 and args[1].type == "array"
                    cmd_val = _ts_const_string_value(args[0], const_str_map)
                    arg_vals = (
                        [_ts_const_string_value(c, const_str_map) for c in args[1].named_children]
                        if has_array_args
                        else []
                    )
                    verdict = (
                        _classify_subprocess_argv(cmd_val, arg_vals) if has_array_args else None
                    )
                    if has_shell_true or verdict == "unsafe_subprocess":
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_subprocess",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=raw_sub[:120],
                            )
                        )
                    elif (
                        has_array_args
                        and not has_shell_unknown
                        and verdict == "safe_subprocess_list"
                    ):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="safe_subprocess_list",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=raw_sub[:120],
                            )
                        )
                elif tail in _JS_UNSAFE_PROC_FUNCS and args:
                    fn.unsafe_sinks.append(
                        AstGuardInfo(
                            kind="unsafe_subprocess",
                            symbol=dotted or tail,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:120],
                        )
                    )
                if tail and tail not in _JS_COERCION_FUNCS:
                    const_indices = tuple(
                        idx for idx, arg in enumerate(args) if _ts_is_const_string(arg, const_vars)
                    )
                    fn.calls.append(
                        _CallSite(
                            name=tail,
                            line=line,
                            const_arg_indices=const_indices,
                            has_multiple_args=len(args) >= 2,
                            arg_count=len(args),
                        )
                    )
        fn.guards = _dedupe_guards(fn.guards)
        fn.sink_defenses = _dedupe_guards(fn.sink_defenses)
        fn.unsafe_sinks = _dedupe_guards(fn.unsafe_sinks)
        return fn

    def _collect_route_call(call_node: Any) -> None:
        dotted, tail = _ts_call_callee(call_node)
        if tail not in _JS_ROUTE_METHODS or "." not in dotted:
            return
        recv = dotted.rsplit(".", 1)[0].lower()
        if not any(tok in recv for tok in ("app", "router", "server", "api", "fastify", "route")):
            return
        args = _ts_args(call_node)
        if not args:
            return
        line = _node_line(call_node)
        route_label = _node_text(args[0]).strip("'\"`")
        ep = AstGuardInfo(
            kind="entrypoint",
            symbol=f"{dotted}({route_label})",
            file_path=rel_path,
            line=line,
            detail=f"{dotted}('{route_label}', ...)",
        )
        route_guards: list[AstGuardInfo] = []
        for arg in args[1:]:
            if arg.type in {"arrow_function", "function_expression"}:
                body = arg.child_by_field_name("body")
                if body is not None:
                    fn = _inspect_body(
                        f"<route:{line}>",
                        _node_line(call_node),
                        _node_end_line(arg),
                        body,
                        [],
                        extra_eps=[ep],
                        extra_guards=route_guards,
                    )
                    info.functions.append(fn)
                    info.entrypoints.append(ep)
                    info.guards.extend(fn.guards)
                continue
            cand = _node_text(arg)
            sym = _tail_ident(cand.split("(", 1)[0])
            if _is_auth_symbol(sym):
                g = AstGuardInfo(
                    kind="upstream_auth_guard",
                    symbol=sym,
                    file_path=rel_path,
                    line=_node_line(arg),
                    detail=cand[:100],
                )
                route_guards.append(g)
                info.guards.append(g)
            elif arg.type in {"identifier", "member_expression"}:
                # Callback reference to a named controller/handler function.
                info.functions.append(
                    _FunctionInfo(
                        name=f"<route:{line}>",
                        file_path=rel_path,
                        start_line=line,
                        end_line=_node_end_line(call_node),
                        is_entrypoint=True,
                        entrypoints=[ep],
                        guards=list(route_guards),
                        calls=[_CallSite(name=sym, line=_node_line(arg), is_callback_ref=True)],
                    )
                )
                info.entrypoints.append(ep)

    def _extract_param_names(params_node: Any) -> list[str]:
        if params_node is None:
            return []
        names: list[str] = []
        for c in params_node.named_children:
            name_node = c.child_by_field_name("pattern") or c.child_by_field_name("name")
            if name_node is not None:
                names.append(_node_text(name_node))
            elif c.type == "identifier":
                names.append(_node_text(c))
        return names

    for node in _walk_ts(root):
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is not None and body is not None:
                fn_name = _node_text(name_node)
                eps = []
                if is_next_route and fn_name in _NEXT_HTTP_HANDLERS:
                    eps.append(
                        AstGuardInfo(
                            kind="entrypoint",
                            symbol=fn_name,
                            file_path=rel_path,
                            line=_node_line(node),
                            detail=f"Next.js route {fn_name}",
                        )
                    )
                fn = _inspect_body(
                    fn_name,
                    _node_line(node),
                    _node_end_line(node),
                    body,
                    _extract_param_names(node.child_by_field_name("parameters")),
                    extra_eps=eps,
                )
                info.functions.append(fn)
                info.entrypoints.extend(fn.entrypoints)
                info.guards.extend(fn.guards)
        elif node.type == "method_definition":
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is not None and body is not None:
                fn = _inspect_body(
                    _node_text(name_node),
                    _node_line(node),
                    _node_end_line(node),
                    body,
                    _extract_param_names(node.child_by_field_name("parameters")),
                )
                info.functions.append(fn)
                info.guards.extend(fn.guards)
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if (
                name_node is not None
                and val_node is not None
                and val_node.type in {"arrow_function", "function_expression"}
            ):
                body = val_node.child_by_field_name("body")
                if body is not None:
                    fn_name = _node_text(name_node)
                    eps = []
                    if is_next_route and fn_name in _NEXT_HTTP_HANDLERS:
                        eps.append(
                            AstGuardInfo(
                                kind="entrypoint",
                                symbol=fn_name,
                                file_path=rel_path,
                                line=_node_line(node),
                                detail=f"Next.js route {fn_name}",
                            )
                        )
                    fn = _inspect_body(
                        fn_name,
                        _node_line(node),
                        _node_end_line(val_node),
                        body,
                        _extract_param_names(val_node.child_by_field_name("parameters")),
                        extra_eps=eps,
                    )
                    info.functions.append(fn)
                    info.entrypoints.extend(fn.entrypoints)
                    info.guards.extend(fn.guards)
        elif node.type == "call_expression":
            _collect_route_call(node)

    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    info.middleware = _dedupe_guards(info.middleware)
    return info


# ---------------------------------------------------------------------------
# Go AST extraction
# ---------------------------------------------------------------------------


def _go_param_names(params_node: Any) -> list[str]:
    if params_node is None:
        return []
    names: list[str] = []
    for decl in params_node.named_children:
        if decl.type == "parameter_declaration":
            for child in decl.children_by_field_name("name"):
                names.append(_node_text(child))
    return names


def _extract_go_ast_info(rel_path: str, text: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language="go")
    parser = _get_ts_parser("go")
    if parser is None:
        return info
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node

    for node in _walk_ts(root):
        if node.type == "import_spec":
            path_node = node.child_by_field_name("path")
            if path_node is not None:
                info.imports.append(_node_text(path_node).strip('"'))
        elif node.type in {"function_declaration", "method_declaration"}:
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is None or body is None:
                continue
            fn_name = _node_text(name_node)
            params = _go_param_names(node.child_by_field_name("parameters"))
            fn = _FunctionInfo(
                name=fn_name,
                file_path=rel_path,
                start_line=_node_line(node),
                end_line=_node_end_line(node),
                params=params,
            )
            const_vars: set[str] = set()
            const_str_map: dict[str, str] = {}
            dyn_sql_vars: set[str] = set()
            has_clean = False
            local_middleware: list[AstGuardInfo] = []

            for sub in _walk_ts(body):
                if sub.type in {"short_var_declaration", "assignment_statement"}:
                    left = sub.child_by_field_name("left")
                    right = sub.child_by_field_name("right")
                    op_node = sub.child_by_field_name("operator")
                    op = _node_text(op_node) if op_node is not None else ":="
                    if left is not None and right is not None:
                        lhs_nodes = list(left.named_children)
                        rhs_nodes = list(right.named_children)
                        if len(lhs_nodes) == len(rhs_nodes):
                            for lhs_n, rhs_n in zip(lhs_nodes, rhs_nodes, strict=False):
                                if lhs_n.type == "identifier":
                                    _ts_apply_assignment(
                                        _node_text(lhs_n),
                                        rhs_n,
                                        const_vars,
                                        const_str_map,
                                        dyn_sql_vars,
                                        op=op,
                                    )
                        else:
                            for lhs_n in lhs_nodes:
                                if lhs_n.type == "identifier":
                                    lhs = _node_text(lhs_n)
                                    const_vars.discard(lhs)
                                    const_str_map.pop(lhs, None)
                elif sub.type == "if_statement":
                    cond = sub.child_by_field_name("condition")
                    cond_text = _node_text(cond) if cond is not None else ""
                    low = cond_text.lower()
                    if "strings.hasprefix" in low and (has_clean or "filepath.clean" in low):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="path_containment",
                                symbol="filepath.Clean+HasPrefix",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=f"if {cond_text[:100]}",
                            )
                        )
                    if _is_allowlist_name(cond_text):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="ssrf_allowlist",
                                symbol="host_allowlist",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=f"if {cond_text[:100]}",
                            )
                        )
                elif sub.type == "call_expression":
                    dotted, tail = _ts_call_callee(sub)
                    args = _ts_args(sub)
                    line = _node_line(sub)
                    if dotted == "filepath.Clean":
                        has_clean = True
                    if tail == "Use" and args:
                        for arg in args:
                            sym = _tail_ident(_node_text(arg).split("(", 1)[0])
                            if _is_auth_symbol(sym):
                                g = AstGuardInfo(
                                    kind="upstream_auth_guard",
                                    symbol=sym,
                                    file_path=rel_path,
                                    line=_node_line(arg),
                                    detail=_node_text(sub)[:100],
                                )
                                local_middleware.append(g)
                                info.middleware.append(g)
                                fn.guards.append(g)
                    if tail in _GO_ROUTE_METHODS and args:
                        is_http = dotted in {"http.HandleFunc", "http.Handle"}
                        if is_http or "." in dotted:
                            route_label = _node_text(args[0]).strip('"')
                            ep = AstGuardInfo(
                                kind="entrypoint",
                                symbol=f"{dotted}({route_label})",
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:110],
                            )
                            info.entrypoints.append(ep)
                            # Register callback target(s) in route args as reachable from this route + middleware.
                            for arg in args[1:]:
                                if arg.type == "func_literal":
                                    inline_calls: list[_CallSite] = []
                                    for inner in _walk_ts(arg):
                                        if inner.type == "call_expression":
                                            _, inner_tail = _ts_call_callee(inner)
                                            if inner_tail:
                                                cs = _CallSite(
                                                    name=inner_tail, line=_node_line(inner)
                                                )
                                                fn.calls.append(cs)
                                                inline_calls.append(cs)
                                    info.functions.append(
                                        _FunctionInfo(
                                            name=f"<route:{line}>",
                                            file_path=rel_path,
                                            start_line=line,
                                            end_line=_node_end_line(arg),
                                            is_entrypoint=True,
                                            entrypoints=[ep],
                                            guards=list(local_middleware),
                                            calls=inline_calls,
                                        )
                                    )
                                else:
                                    cb = _tail_ident(_node_text(arg).split("(", 1)[0])
                                    if cb and not _is_auth_symbol(cb):
                                        fn.calls.append(
                                            _CallSite(
                                                name=cb, line=_node_line(arg), is_callback_ref=True
                                            )
                                        )
                                        info.functions.append(
                                            _FunctionInfo(
                                                name=f"<route:{line}>",
                                                file_path=rel_path,
                                                start_line=line,
                                                end_line=_node_end_line(sub),
                                                is_entrypoint=True,
                                                entrypoints=[ep],
                                                guards=list(local_middleware),
                                                calls=[
                                                    _CallSite(
                                                        name=cb,
                                                        line=_node_line(arg),
                                                        is_callback_ref=True,
                                                    )
                                                ],
                                            )
                                        )
                    if tail in _GO_COERCION_FUNCS and args:
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="typed_coercion",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:100],
                            )
                        )
                    if tail in _GO_SQL_METHODS and args:
                        sql_idx = 1 if tail.endswith("Context") and len(args) >= 2 else 0
                        sql_arg = args[sql_idx]
                        has_params = len(args) > sql_idx + 1
                        is_dyn = _ts_is_dynamic_sql(sql_arg, const_vars) or (
                            sql_arg.type == "identifier" and _node_text(sql_arg) in dyn_sql_vars
                        )
                        is_const = _ts_is_const_string(sql_arg, const_vars)
                        if is_dyn:
                            fn.unsafe_sinks.append(
                                AstGuardInfo(
                                    kind="unsafe_sql_sink",
                                    symbol=dotted or tail,
                                    file_path=rel_path,
                                    line=line,
                                    detail=_node_text(sub)[:120],
                                )
                            )
                        elif is_const and has_params:
                            fn.sink_defenses.append(
                                AstGuardInfo(
                                    kind="parameterized_sql",
                                    symbol=dotted or tail,
                                    file_path=rel_path,
                                    line=line,
                                    detail=_node_text(sub)[:120],
                                )
                            )
                        elif is_const and not has_params:
                            fn.sink_defenses.append(
                                AstGuardInfo(
                                    kind="constant_only_input",
                                    symbol=dotted or tail,
                                    file_path=rel_path,
                                    line=line,
                                    detail=f"constant SQL in {dotted or tail}",
                                )
                            )
                            fn.sink_defenses.append(
                                AstGuardInfo(
                                    kind="parameterized_sql",
                                    symbol=dotted or tail,
                                    file_path=rel_path,
                                    line=line,
                                    detail=f"constant SQL in {dotted or tail}",
                                )
                            )
                        elif (
                            sql_arg.type == "identifier"
                            and _node_text(sql_arg) in params
                            and has_params
                        ):
                            fn.sql_param_wrapper_lines[line] = (
                                dotted or tail,
                                params.index(_node_text(sql_arg)),
                            )
                    if dotted in {"exec.Command", "exec.CommandContext"} and args:
                        cmd_idx = 1 if dotted.endswith("Context") and len(args) >= 2 else 0
                        cmd_val = _ts_const_string_value(args[cmd_idx], const_str_map)
                        arg_vals = [
                            _ts_const_string_value(a, const_str_map) for a in args[cmd_idx + 1 :]
                        ]
                        verdict = _classify_subprocess_argv(cmd_val, arg_vals)
                        if verdict == "unsafe_subprocess":
                            fn.unsafe_sinks.append(
                                AstGuardInfo(
                                    kind="unsafe_subprocess",
                                    symbol=dotted,
                                    file_path=rel_path,
                                    line=line,
                                    detail=_node_text(sub)[:120],
                                )
                            )
                        elif verdict == "safe_subprocess_list":
                            fn.sink_defenses.append(
                                AstGuardInfo(
                                    kind="safe_subprocess_list",
                                    symbol=dotted,
                                    file_path=rel_path,
                                    line=line,
                                    detail=_node_text(sub)[:120],
                                )
                            )
                    if tail and tail not in _GO_COERCION_FUNCS:
                        const_indices = tuple(
                            idx
                            for idx, arg in enumerate(args)
                            if _ts_is_const_string(arg, const_vars)
                        )
                        fn.calls.append(
                            _CallSite(
                                name=tail,
                                line=line,
                                const_arg_indices=const_indices,
                                has_multiple_args=len(args) >= 2,
                                arg_count=len(args),
                            )
                        )
            fn.guards = _dedupe_guards(fn.guards)
            fn.sink_defenses = _dedupe_guards(fn.sink_defenses)
            fn.unsafe_sinks = _dedupe_guards(fn.unsafe_sinks)
            info.functions.append(fn)
            info.guards.extend(fn.guards)

    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    info.middleware = _dedupe_guards(info.middleware)
    return info


# ---------------------------------------------------------------------------
# Java AST extraction
# ---------------------------------------------------------------------------


def _java_annotations(modifiers_node: Any) -> list[tuple[str, str, int]]:
    if modifiers_node is None:
        return []
    out: list[tuple[str, str, int]] = []
    for child in modifiers_node.named_children:
        if child.type in {"annotation", "marker_annotation"}:
            name_node = child.child_by_field_name("name")
            if name_node is not None:
                out.append((_node_text(name_node), _node_text(child), _node_line(child)))
    return out


def _extract_java_ast_info(rel_path: str, text: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language="java")
    parser = _get_ts_parser("java")
    if parser is None:
        return info
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node

    class_guards: dict[int, list[AstGuardInfo]] = {}
    for node in _walk_ts(root):
        if node.type == "import_declaration":
            raw = (
                _node_text(node)
                .removeprefix("import")
                .strip()
                .rstrip(";")
                .removeprefix("static ")
                .strip()
            )
            if raw:
                info.imports.append(raw)
        elif node.type == "class_declaration":
            mods = next((c for c in node.children if c.type == "modifiers"), None)
            cg: list[AstGuardInfo] = []
            for ann_name, ann_text, ann_line in _java_annotations(mods):
                if ann_name in _JAVA_AUTH_ANNOTATIONS:
                    g = AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol=ann_name,
                        file_path=rel_path,
                        line=ann_line,
                        detail=ann_text[:110],
                    )
                    cg.append(g)
                    info.middleware.append(g)
            class_guards[node.id] = cg

    def _class_guards_for(method_node: Any) -> list[AstGuardInfo]:
        parent = method_node.parent
        while parent is not None:
            if parent.id in class_guards:
                return class_guards[parent.id]
            parent = parent.parent
        return []

    for node in _walk_ts(root):
        if node.type != "method_declaration":
            continue
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None:
            continue
        fn_name = _node_text(name_node)
        params_node = node.child_by_field_name("parameters")
        params = [
            _node_text(p.child_by_field_name("name"))
            for p in (params_node.named_children if params_node is not None else ())
            if p.child_by_field_name("name") is not None
        ]
        fn = _FunctionInfo(
            name=fn_name,
            file_path=rel_path,
            start_line=_node_line(node),
            end_line=_node_end_line(node),
            params=params,
            guards=list(_class_guards_for(node)),
        )
        mods = next((c for c in node.children if c.type == "modifiers"), None)
        for ann_name, ann_text, ann_line in _java_annotations(mods):
            if ann_name in _JAVA_ROUTE_ANNOTATIONS:
                ep = AstGuardInfo(
                    kind="entrypoint",
                    symbol=fn_name,
                    file_path=rel_path,
                    line=ann_line,
                    detail=ann_text[:110],
                )
                fn.is_entrypoint = True
                fn.entrypoints.append(ep)
            elif ann_name in _JAVA_AUTH_ANNOTATIONS:
                fn.guards.append(
                    AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol=ann_name,
                        file_path=rel_path,
                        line=ann_line,
                        detail=ann_text[:110],
                    )
                )
            elif ann_name == "Query" and _JPA_NAMED_OR_POS_RE.search(ann_text):
                fn.sink_defenses.append(
                    AstGuardInfo(
                        kind="parameterized_sql",
                        symbol="@Query",
                        file_path=rel_path,
                        line=ann_line,
                        detail=ann_text[:120],
                    )
                )

        const_vars: set[str] = set()
        const_str_map: dict[str, str] = {}
        dyn_sql_vars: set[str] = set()
        has_normalize = False

        for sub in _walk_ts(body):
            if sub.type == "variable_declarator":
                vn = sub.child_by_field_name("name")
                vv = sub.child_by_field_name("value")
                if vn is not None and vv is not None and vn.type == "identifier":
                    _ts_apply_assignment(
                        _node_text(vn),
                        vv,
                        const_vars,
                        const_str_map,
                        dyn_sql_vars,
                        op="=",
                    )
            elif sub.type == "assignment_expression":
                left = sub.child_by_field_name("left")
                right = sub.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier":
                    op_node = sub.child_by_field_name("operator")
                    op = _node_text(op_node) if op_node is not None else "="
                    _ts_apply_assignment(
                        _node_text(left),
                        right,
                        const_vars,
                        const_str_map,
                        dyn_sql_vars,
                        op=op,
                    )
            elif sub.type == "if_statement":
                cond = sub.child_by_field_name("condition")
                cond_text = _node_text(cond) if cond is not None else ""
                low = cond_text.lower()
                if "startswith(" in low and (has_normalize or "normalize()" in low):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="path_containment",
                            symbol="normalize+startsWith",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
                if _is_allowlist_name(cond_text) and not re.search(
                    r"\bgethost\s*\(\s*\)\s*\.\s*(?:contains|indexOf|startsWith|endsWith)\s*\(",
                    low,
                ):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="ssrf_allowlist",
                            symbol="host_allowlist",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
            elif sub.type == "object_creation_expression":
                type_node = sub.child_by_field_name("type")
                tname = _node_text(type_node) if type_node is not None else ""
                if _tail_ident(tname) == "ProcessBuilder":
                    raw = _node_text(sub)
                    pb_args = _ts_args(sub)
                    argv_nodes = pb_args
                    if len(pb_args) == 1 and pb_args[0].type == "method_invocation":
                        mname_node = pb_args[0].child_by_field_name("name")
                        mtail = _node_text(mname_node) if mname_node is not None else ""
                        if mtail in {"asList", "of", "singletonList"}:
                            argv_nodes = _ts_args(pb_args[0])
                        else:
                            argv_nodes = []
                    cmd_val = (
                        _ts_const_string_value(argv_nodes[0], const_str_map)
                        if argv_nodes
                        else None
                    )
                    arg_vals = [_ts_const_string_value(a, const_str_map) for a in argv_nodes[1:]]
                    verdict = _classify_subprocess_argv(cmd_val, arg_vals)
                    if verdict == "unsafe_subprocess":
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_subprocess",
                                symbol="ProcessBuilder",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=raw[:120],
                            )
                        )
                    elif verdict == "safe_subprocess_list":
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="safe_subprocess_list",
                                symbol="ProcessBuilder",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=raw[:120],
                            )
                        )
            elif sub.type == "method_invocation":
                name_n = sub.child_by_field_name("name")
                tail = _node_text(name_n) if name_n is not None else ""
                obj_n = sub.child_by_field_name("object")
                dotted = f"{_node_text(obj_n)}.{tail}" if obj_n is not None else tail
                args = _ts_args(sub)
                line = _node_line(sub)
                if tail == "normalize":
                    has_normalize = True
                if tail in _JAVA_COERCION_FUNCS and args:
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="typed_coercion",
                            symbol=dotted,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if tail in _JAVA_SQL_METHODS and args:
                    sql_arg = args[0]
                    is_dyn = _ts_is_dynamic_sql(sql_arg, const_vars) or (
                        sql_arg.type == "identifier" and _node_text(sql_arg) in dyn_sql_vars
                    )
                    is_const = _ts_is_const_string(sql_arg, const_vars)
                    if is_dyn:
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_sql_sink",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const and "?" in _node_text(sql_arg):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const:
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="constant_only_input",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted}",
                            )
                        )
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted}",
                            )
                        )
                    elif sql_arg.type == "identifier" and _node_text(sql_arg) in params:
                        fn.sql_param_wrapper_lines[line] = (
                            dotted,
                            params.index(_node_text(sql_arg)),
                        )
                if tail and tail not in _JAVA_COERCION_FUNCS:
                    const_indices = tuple(
                        idx for idx, arg in enumerate(args) if _ts_is_const_string(arg, const_vars)
                    )
                    fn.calls.append(
                        _CallSite(
                            name=tail,
                            line=line,
                            const_arg_indices=const_indices,
                            has_multiple_args=len(args) >= 2,
                            arg_count=len(args),
                        )
                    )
        fn.guards = _dedupe_guards(fn.guards)
        fn.sink_defenses = _dedupe_guards(fn.sink_defenses)
        fn.unsafe_sinks = _dedupe_guards(fn.unsafe_sinks)
        info.functions.append(fn)
        info.entrypoints.extend(fn.entrypoints)
        info.guards.extend(fn.guards)

    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    info.middleware = _dedupe_guards(info.middleware)
    return info


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def extract_file_ast_info(rel_path: str, text: str) -> FileAstInfo:
    """Extract routes, auth guards, middleware, call sites, and sink safety facts."""
    norm = _normalize_rel(rel_path)
    language = _detect_language(norm)
    if not text or language == "unknown":
        return FileAstInfo(rel_path=norm, language=language)
    if language == "python":
        return _extract_python_ast_info(norm, text)
    if language in {"javascript", "typescript", "tsx"}:
        return _extract_js_ts_ast_info(norm, text, language)
    if language == "go":
        return _extract_go_ast_info(norm, text)
    if language == "java":
        return _extract_java_ast_info(norm, text)
    return FileAstInfo(rel_path=norm, language=language)


def _find_enclosing_function(
    info: FileAstInfo, line_start: int | None, line_end: int | None
) -> _FunctionInfo | None:
    if line_start is None:
        return None
    end = line_end if line_end is not None and line_end >= line_start else line_start
    matches = [
        fn
        for fn in info.functions
        if fn.start_line <= line_start <= fn.end_line
        or fn.start_line <= end <= fn.end_line
        or (line_start <= fn.start_line and fn.end_line <= end)
    ]
    if not matches:
        return None
    # Prefer innermost enclosing span.
    matches.sort(key=lambda f: (f.end_line - f.start_line, f.start_line))
    return matches[0]


def _resolve_callees(
    caller_info: FileAstInfo,
    call_name: str,
    ast_cache: dict[str, FileAstInfo],
) -> list[_FunctionInfo]:
    same_file = [fn for fn in caller_info.functions if fn.name == call_name]
    if same_file:
        return same_file
    imported_hits: list[_FunctionInfo] = []
    other_hits: list[_FunctionInfo] = []
    import_stems = {
        re.split(r"[./\\]", spec.rstrip("/"))[-1].lower() for spec in caller_info.imports if spec
    }
    for path, finfo in ast_cache.items():
        if path == caller_info.rel_path:
            continue
        matched = [fn for fn in finfo.functions if fn.name == call_name]
        if not matched:
            continue
        stem = PurePosixPath(path).stem.lower()
        if stem in import_stems:
            imported_hits.extend(matched)
        else:
            other_hits.extend(matched)
    if imported_hits:
        return imported_hits
    if call_name.lower() in _GENERIC_CALLER_NAMES and len(other_hits) > 1:
        return []
    return other_hits[:2]


def enrich_cross_file_context(
    rel_path: str,
    line_start: int | None,
    line_end: int | None,
    file_map: dict[str, str],
    symbol_index_callers: list[Any] | None = None,
    *,
    max_hops: int = 3,
    max_chars: int = 2400,
) -> AstEnrichment:
    """Trace upstream callers (up to ``max_hops``) and 1-hop downward helpers via AST."""
    norm_rel = _normalize_rel(rel_path)
    norm_map = {_normalize_rel(k): v for k, v in file_map.items()}
    if norm_rel not in norm_map:
        return AstEnrichment()

    ast_cache: dict[str, FileAstInfo] = {
        path: extract_file_ast_info(path, src) for path, src in norm_map.items()
    }
    target_info = ast_cache[norm_rel]
    if target_info.language == "unknown":
        return AstEnrichment()

    # Build reverse call index: callee_name -> list of (caller_file, _FunctionInfo, _CallSite).
    rev_calls: dict[str, list[tuple[str, _FunctionInfo, _CallSite]]] = {}
    for path, finfo in ast_cache.items():
        for fn in finfo.functions:
            for call in fn.calls:
                rev_calls.setdefault(call.name, []).append((path, fn, call))

    allowed_caller_files: set[str] | None = None
    if symbol_index_callers is not None:
        allowed_caller_files = {
            _normalize_rel(c.file_path) for c in symbol_index_callers if getattr(c, "file_path", "")
        }

    entrypoints: list[AstGuardInfo] = []
    guards: list[AstGuardInfo] = []
    sink_defenses: list[AstGuardInfo] = []
    unsafe_notes: list[AstGuardInfo] = []
    hops_traced = 0
    caller_chain_lines: list[str] = []

    enclosing = _find_enclosing_function(target_info, line_start, line_end)
    if line_start is None:
        # Whole-file context: collect file entrypoints & guards, trace callers of defined functions.
        entrypoints.extend(target_info.entrypoints)
        guards.extend(target_info.guards)
        guards.extend(target_info.middleware)
        seeds = [fn for fn in target_info.functions if not fn.name.startswith("<")]
    elif enclosing is not None:
        entrypoints.extend(enclosing.entrypoints)
        guards.extend(enclosing.guards)
        guards.extend(target_info.middleware)
        seeds = [enclosing]
    else:
        entrypoints.extend(target_info.entrypoints)
        guards.extend(target_info.middleware)
        seeds = []

    # Upward BFS caller trace (up to max_hops, cycle-safe).
    queue: deque[tuple[str, str, int]] = deque()
    visited_funcs: set[tuple[str, str]] = set()
    for seed in seeds:
        key = (norm_rel, seed.name)
        if key not in visited_funcs:
            visited_funcs.add(key)
            queue.append((norm_rel, seed.name, 0))

    effective_max_hops = max(0, max_hops)
    while queue:
        cur_file, cur_fn_name, hop = queue.popleft()
        if hop >= effective_max_hops:
            continue
        if cur_fn_name.lower() in _GENERIC_CALLER_NAMES and hop > 0:
            continue
        for caller_file, caller_fn, call in rev_calls.get(cur_fn_name, ()):
            if caller_file == cur_file and caller_fn.name == cur_fn_name:
                continue
            # Respect symbol_index_callers hint only for hop 1 when it is non-empty.
            if (
                hop == 0
                and allowed_caller_files
                and caller_file != cur_file
                and caller_file not in allowed_caller_files
                and not caller_fn.is_entrypoint
            ):
                continue
            next_hop = hop + 1
            hops_traced = max(hops_traced, next_hop)
            caller_info = ast_cache[caller_file]
            if caller_fn.entrypoints:
                entrypoints.extend(caller_fn.entrypoints)
            # Only collect guards on the caller that are decorators/middleware or appear up to the call line.
            for g in caller_fn.guards:
                if g.line <= call.line:
                    guards.append(g)
            guards.extend(caller_info.middleware)
            if len(caller_chain_lines) < 12:
                ep_tag = " [entrypoint]" if caller_fn.is_entrypoint else ""
                caller_chain_lines.append(
                    f"Hop {next_hop}: `{caller_file}:{call.line}` `{caller_fn.name}` -> `{cur_fn_name}`{ep_tag}"
                )
            key = (caller_file, caller_fn.name)
            if key not in visited_funcs and not caller_fn.name.startswith("<"):
                visited_funcs.add(key)
                queue.append((caller_file, caller_fn.name, next_hop))

    # Sink-range inspection + 1-hop downward helper inspection (ONLY when line range is provided).
    if line_start is not None and enclosing is not None:
        end = line_end if line_end is not None and line_end >= line_start else line_start
        for sd in enclosing.sink_defenses:
            if line_start <= sd.line <= end:
                sink_defenses.append(sd)
            elif (
                sd.kind in {"path_containment", "ssrf_allowlist", "typed_coercion"}
                and sd.line <= end
            ):
                sink_defenses.append(sd)
        for us in enclosing.unsafe_sinks:
            if line_start <= us.line <= end:
                unsafe_notes.append(us)
        # 1-hop downward helper inspection for calls inside the sink lines.
        sink_calls = [c for c in enclosing.calls if line_start <= c.line <= end]
        for call in sink_calls:
            for callee in _resolve_callees(target_info, call.name, ast_cache):
                for sd in callee.sink_defenses:
                    sink_defenses.append(sd)
                for _wline, (w_sym, sql_param_idx) in callee.sql_param_wrapper_lines.items():
                    sql_is_const = sql_param_idx in call.const_arg_indices
                    if sql_is_const and call.has_multiple_args:
                        sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=f"{callee.name}->{w_sym}",
                                file_path=callee.file_path,
                                line=_wline,
                                detail=f"parameterized wrapper {callee.name} called with constant SQL",
                            )
                        )
                    elif not sql_is_const:
                        unsafe_notes.append(
                            AstGuardInfo(
                                kind="unsafe_sql_sink",
                                symbol=f"{callee.name}->{w_sym}",
                                file_path=callee.file_path,
                                line=_wline,
                                detail=f"wrapper {callee.name} called with dynamic SQL at {norm_rel}:{call.line}",
                            )
                        )
                for us in callee.unsafe_sinks:
                    unsafe_notes.append(us)

    # Dedupe and assemble sink_safety list.
    entrypoints = _dedupe_guards(entrypoints)
    guards = _dedupe_guards(guards)
    sink_defenses = _dedupe_guards(sink_defenses)
    unsafe_notes = _dedupe_guards(unsafe_notes)

    # Never report parameterized_sql / safe_subprocess_list / constant_only_input
    # when an unsafe sink of the same class is also present on the inspected sink/helper.
    unsafe_kinds = {u.kind for u in unsafe_notes}
    filtered_sink_defenses: list[AstGuardInfo] = []
    for sd in sink_defenses:
        if "unsafe_sql_sink" in unsafe_kinds and sd.kind in {
            "parameterized_sql",
            "constant_only_input",
        }:
            continue
        if "unsafe_subprocess" in unsafe_kinds and sd.kind in {
            "safe_subprocess_list",
            "constant_only_input",
        }:
            continue
        filtered_sink_defenses.append(sd)

    sink_safety_set: list[str] = []
    for sd in filtered_sink_defenses:
        if sd.kind not in sink_safety_set:
            sink_safety_set.append(sd.kind)
    for g in guards:
        if g.kind == "upstream_auth_guard" and "upstream_auth_guard" not in sink_safety_set:
            sink_safety_set.append("upstream_auth_guard")

    # Combine concrete sink defenses into guards so downstream callers have full file:line evidence.
    all_guards = _dedupe_guards([*filtered_sink_defenses, *guards])

    summary_lines: list[str] = []
    if hops_traced > 0:
        summary_lines.append(f"AST caller hops traced: {hops_traced}")
    for ep in entrypoints[:4]:
        summary_lines.append(f"AST entrypoint: `{ep.file_path}:{ep.line}` {ep.detail}")
    for line in caller_chain_lines[:6]:
        summary_lines.append(f"AST {line}")
    for sd in filtered_sink_defenses[:6]:
        summary_lines.append(f"AST sink safety: `{sd.file_path}:{sd.line}` [{sd.kind}] {sd.detail}")
    for g in guards[:6]:
        summary_lines.append(f"AST guard: `{g.file_path}:{g.line}` [{g.kind}] {g.detail}")
    for us in unsafe_notes[:4]:
        summary_lines.append(f"AST unsafe sink: `{us.file_path}:{us.line}` [{us.kind}] {us.detail}")

    return AstEnrichment(
        entrypoints=entrypoints,
        guards=all_guards,
        sink_safety=sink_safety_set,
        hops_traced=hops_traced,
        summary_lines=_truncate_lines(summary_lines, max_chars),
    )


__all__ = [
    "AstEnrichment",
    "AstGuardInfo",
    "FileAstInfo",
    "enrich_cross_file_context",
    "extract_file_ast_info",
    "matching_defenses_for_vuln",
]
