"""Deterministic multi-language Route x Authz Matrix extractor.

Extracts HTTP routes and authorization guards across Python (FastAPI, Flask,
Django), TS/JS (Express, Fastify, Next.js API routes, NestJS), Go (Gin, Echo,
Chi, net/http), and Java (Spring) without LLM calls.
"""

from __future__ import annotations

import ast
import os
import re
import stat
import tempfile
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import IO, Any

from app.services.audit_engine.ast_context import _get_ts_parser, _node_line, _node_text, _walk_ts
from app.services.audit_engine.protocol_modeling import (
    empty_modern_protocols,
    model_modern_protocols,
)

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "vendor",
        "coverage",
        "__MACOSX",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "testdata",
        "fixtures",
        "e2e",
    }
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|.*_test\.py$|.*_test\.go$|.*\.(?:test|spec)\.[cm]?[jt]sx?$"
    r"|.*Tests?\.java$|^conftest\.py$)"
)
_SOURCE_SUFFIXES = frozenset({".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java"})
_MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
_MAX_ZIP_ENTRIES = 25000
_DEFAULT_MAX_ZIP_BYTES = 64 * 1024 * 1024

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_EXPLICIT_AUTHZ_RE = re.compile(
    r"require_project_permission|get_current_admin_user|get_admin_user|current_admin"
    r"|get_current_superuser|require_superuser|is_superuser|is_admin|admin_only|AdminOnly"
    r"|require_?admin|admin_?middleware|require_?roles?|roles?_required|RolesGuard"
    r"|has_?role|hasRole|hasAnyRole|has_?authority|hasAuthority|hasAnyAuthority"
    r"|has_?permission|hasPermission|permission_?required|PermissionRequired|PermissionsGuard"
    r"|require_?permissions?|require_?scope|scopes?_required|SecurityScopes"
    r"|require_?owner(?:ship)?|check_?owner(?:ship)?|check_?permissions?|check_?roles?"
    r"|check_?tenant|require_?tenant|enforce_?policy|\bauthorize\b|\bpolicy\b|\brbac\b|\bacl\b"
    r"|PreAuthorize|PostAuthorize|\bSecured\b|RolesAllowed|RoleMiddleware|IsAdminUser"
    r"|\broles\s*\(|requires_?scope|requires_?role|requires_?permission",
    re.I,
)
_AUTHENTICATED_RE = re.compile(
    r"get_current_user|get_current_active_user|current_user|login_required|jwt_required"
    r"|requires_?auth|require_?auth|require_?login|require_?session|require_?user"
    r"|require_?token|verify_?token|VerifyToken|verify_?jwt|VerifyJWT|\bauthenticate\b"
    r"|is_?authenticated|IsAuthenticated|AuthGuard|JwtAuthGuard|PassportAuthGuard"
    r"|AuthMiddleware|JWTMiddleware|JwtMiddleware|SessionMiddleware|BearerAuth|HTTPBearer"
    r"|auth_?required|authMiddleware|check_?auth|ensure_?auth|ensureAuthenticated"
    r"|withAuth|getServerSession|getSession|require_?api_?key|verify_?api_?key"
    r"|expressjwt|jwt_?auth|token_?required|\bjwt\b|\bprotect\b|\bSecurity\b",
    re.I,
)
_PUBLIC_SYMBOL_RE = re.compile(
    r"^(?:@)?(?:public|public_route|public_endpoint|public_api|AllowAny|allow_any"
    r"|AnonymousAllowed|PermitAll|permitAll|skip_?auth|SkipAuth|no_?auth|NoAuth"
    r"|unauthenticated|IS_PUBLIC)$",
    re.I,
)
_PUBLIC_COMMENT_RE = re.compile(
    r"(?:#|//|/\*)\s*(?:@?public|allow[-_\s]?anonymous|no[-_\s]?auth|unauthenticated)\b",
    re.I,
)
_PUBLIC_SEGMENTS = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "logout",
        "signout",
        "sign-out",
        "register",
        "signup",
        "sign-up",
        "health",
        "healthz",
        "ready",
        "readyz",
        "live",
        "livez",
        "ping",
        "docs",
        "redoc",
        "openapi.json",
        "openapi.yaml",
        "swagger",
        "swagger-ui",
        "favicon.ico",
        "robots.txt",
        ".well-known",
    }
)
_PUBLIC_SUFFIXES = (
    "/auth/token",
    "/auth/refresh",
    "/oauth/callback",
    "/forgot-password",
    "/reset-password",
    "/verify-email",
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|api|internal|private|manage|users?|roles?|permissions?|settings?"
    r"|config|billing|payments?|orders?|projects?|tasks?|secrets?|keys?|tokens?|exports?"
    r"|delete|exec|run|upload|webhooks?)(?:/|$)",
    re.I,
)
_HIGH_RISK_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|roles?|permissions?|users?|keys?|tokens?|secrets?"
    r"|config|settings?|billing|payments?|delete|exports?|exec|run|upload)(?:/|$)",
    re.I,
)
_DYNAMIC_SEG_RE = re.compile(r"^(?::[^/]+|\{[^/]+\}|<[^>]+>|\[[^\]]+\])$")

_PY_ROUTE_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "route", "api_route"}
)
_PY_PRIMITIVE_TYPES = frozenset(
    {
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "Any",
        "object",
        "None",
        "Request",
        "Response",
        "BackgroundTasks",
        "AsyncSession",
        "Session",
        "User",
        "dict",
        "list",
        "set",
        "tuple",
    }
)
_PY_VALIDATION_RE = re.compile(
    r"validate|Serializer|is_valid|model_validate|schema\.load|pydantic|marshmallow|cerberus|jsonschema",
    re.I,
)
_JS_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "all"})
_JS_VALIDATION_RE = re.compile(
    r"\b(?:zod|joi|yup|ajv|validationResult|class-validator|ValidationPipe|ParseIntPipe|ParseUUIDPipe)\b"
    r"|\.(?:safeParse|parse|validate|validateAsync)\s*\(",
    re.I,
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
    }
)
_GO_VALIDATION_RE = re.compile(
    r"\b(?:ShouldBind\w*|BindJSON|BindQuery|Bind|Validate\w*|validator|strconv\.Atoi|uuid\.Parse)\b"
)
_JAVA_METHOD_MAP = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}
_NEXT_ROUTE_RE = re.compile(
    r"(?:^|/)(?:app/(?P<app_rest>(?:.*/)?)route\.[cm]?[jt]sx?$"
    r"|pages/api/(?P<pages_rest>.*)\.[cm]?[jt]sx?$)"
)
_NEXT_HTTP_HANDLERS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


@dataclass
class _RawRoute:
    method: str
    path: str
    file_path: str
    line: int
    handler: str
    framework: str
    direct_guards: list[str] = field(default_factory=list)
    inherited_guards: list[str] = field(default_factory=list)
    public_markers: list[str] = field(default_factory=list)
    has_input_validation: bool = False
    is_dynamic: bool = False
    router_var: str = ""
    raw_subpath: str = ""
    go_pkg_dir: str = ""
    go_fn_kind: str = ""
    go_enclosing_fn: str = ""
    go_param_index: int = -1


@dataclass
class _PyRouterDef:
    var_name: str
    prefix: str = ""
    guards: list[str] = field(default_factory=list)


@dataclass
class _PyIncludeEdge:
    importer_file: str
    parent_var: str
    target_file: str
    target_var: str
    prefix: str
    guards: list[str]


@dataclass
class _GoGroupInfo:
    prefix: str
    guards: list[str] = field(default_factory=list)
    origin_param_index: int = -1
    use_hooks: list[tuple[int, list[str]]] = field(default_factory=list)


@dataclass
class _GoGroupMountEdge:
    pkg_dir: str
    callee_kind: str
    callee_name: str
    arg_index: int
    prefix: str = ""
    guards: list[str] = field(default_factory=list)
    source_fn_kind: str = ""
    source_fn_name: str = ""
    source_param_index: int = -1


def empty_route_matrix() -> dict[str, Any]:
    """Return an empty route matrix matching the API contract."""
    return {
        "files_scanned": 0,
        "frameworks": [],
        "routes": [],
        "summary": {
            "total_routes": 0,
            "explicit_authz": 0,
            "authenticated_only": 0,
            "public_declared": 0,
            "missing_guard": 0,
            "router_inherited": 0,
            "unknown": 0,
            "anomalies": 0,
        },
        "modern_protocols": empty_modern_protocols(),
    }


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _join_paths(prefix: str, subpath: str) -> str:
    parts = [p.strip("/") for p in (prefix, subpath) if p and p.strip("/")]
    if not parts:
        return "/"
    return "/" + "/".join(parts)


_NAMESPACE_SEGS = frozenset({"api", "admin", "internal", "rest", "public", "private"})
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)


def _normalize_group_prefix(path: str) -> str:
    if not path or path == "<dynamic>":
        return ""
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return "/"
    norm = ["{param}" if _DYNAMIC_SEG_RE.match(seg) else seg.lower() for seg in segments]
    prefix: list[str] = []
    for idx, seg in enumerate(norm):
        if seg == "{param}":
            break
        prefix.append(seg)
        if len(prefix) >= 3:
            break
        if idx == 0 and seg not in _NAMESPACE_SEGS and not _VERSION_SEG_RE.match(seg):
            break
        if len(prefix) == 2 and not _VERSION_SEG_RE.match(seg) and seg != "api":
            break
    if not prefix:
        return "/" + norm[0]
    return "/" + "/".join(prefix)


def _is_public_path(path: str) -> bool:
    low = path.lower().rstrip("/")
    if not low or low == "/":
        return False
    segments = [seg for seg in low.split("/") if seg]
    if any(seg in _PUBLIC_SEGMENTS for seg in segments):
        return True
    return any(low.endswith(suffix) for suffix in _PUBLIC_SUFFIXES)


def _classify_guard_symbol(name: str) -> str | None:
    if not name:
        return None
    if _EXPLICIT_AUTHZ_RE.search(name):
        return "explicit_authz"
    if _AUTHENTICATED_RE.search(name):
        return "authenticated_only"
    return None


def _is_public_symbol(name: str) -> bool:
    tail = name.strip().split(".")[-1].rstrip("()")
    return bool(_PUBLIC_SYMBOL_RE.match(tail))


def _has_public_comment(lines: list[str], start_line: int, end_line: int) -> bool:
    lo = max(1, start_line - 1)
    hi = min(len(lines), end_line)
    for lineno in range(lo, hi + 1):
        if _PUBLIC_COMMENT_RE.search(lines[lineno - 1]):
            return True
    return False


def _is_test_file(name: str) -> bool:
    return bool(_TEST_FILE_RE.match(name))


def _recommended_action(guard_status: str, anomaly: bool, method: str) -> str:
    if anomaly:
        return "Add explicit authorization matching protected sibling routes on this resource."
    if guard_status == "explicit_authz":
        return "Verify object-level ownership/tenant scoping inside handler."
    if guard_status == "router_inherited":
        return "Confirm inherited router/class guard enforces required role or permission."
    if guard_status == "authenticated_only":
        if method in _STATE_CHANGING_METHODS:
            return "Add explicit role/permission/ownership check beyond authentication."
        return "Confirm authentication-only access is sufficient for this read endpoint."
    if guard_status == "public_declared":
        return "Confirm endpoint is intentionally public and rate-limited."
    if guard_status == "missing_guard":
        return "Add explicit authentication and authorization guards immediately."
    return "Inspect dynamic/ambiguous registration and verify intended access control."


def _compute_risk_score(
    guard_status: str,
    method: str,
    path: str,
    has_input_validation: bool,
    anomaly: bool,
) -> int:
    base = {
        "explicit_authz": 10,
        "router_inherited": 20,
        "authenticated_only": 30,
        "public_declared": 5,
        "unknown": 40,
        "missing_guard": 65,
    }.get(guard_status, 40)
    if method in _STATE_CHANGING_METHODS:
        if guard_status in {"missing_guard", "unknown"}:
            base += 15
        elif guard_status in {"authenticated_only", "router_inherited"}:
            base += 5
    if _HIGH_RISK_PATH_RE.search(path):
        if guard_status in {"missing_guard", "unknown"}:
            base += 15
        elif guard_status == "authenticated_only":
            base += 5
    if (
        not has_input_validation
        and method in {"POST", "PUT", "PATCH"}
        and guard_status != "public_declared"
    ):
        base += 5
    if anomaly:
        base = max(base + 10, 75)
    return max(0, min(100, base))


def _finalize_routes(raw_routes: list[_RawRoute]) -> list[dict[str, Any]]:
    # First-pass guard status before sibling anomaly analysis.
    prelim: list[tuple[_RawRoute, str, list[str]]] = []
    for r in raw_routes:
        direct = _dedupe(r.direct_guards)
        inherited = _dedupe(r.inherited_guards)
        pub = _dedupe(r.public_markers)
        if pub:
            status = "public_declared"
            guards = pub
        elif any(_classify_guard_symbol(g) == "explicit_authz" for g in direct):
            status = "explicit_authz"
            guards = direct
        elif direct:
            status = "authenticated_only"
            guards = direct
        elif inherited:
            status = "router_inherited"
            guards = inherited
        elif not r.is_dynamic and _is_public_path(r.path):
            status = "public_declared"
            guards = ["public_path"]
        elif r.is_dynamic:
            status = "unknown"
            guards = []
        elif r.method in _STATE_CHANGING_METHODS or _SENSITIVE_PATH_RE.search(r.path):
            status = "missing_guard"
            guards = []
        else:
            status = "_unclassified_static"
            guards = []
        prelim.append((r, status, guards))

    # Group by (framework, normalized resource prefix) for sibling anomaly detection.
    groups: dict[tuple[str, str], list[int]] = {}
    for idx, (r, _, _) in enumerate(prelim):
        prefix = _normalize_group_prefix(r.path)
        if not prefix:
            prefix = f"file:{r.file_path}"
        groups.setdefault((r.framework, prefix), []).append(idx)

    protected_statuses = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
    results: list[dict[str, Any]] = []
    for idx, (r, status, guards) in enumerate(prelim):
        prefix = _normalize_group_prefix(r.path) or f"file:{r.file_path}"
        sibling_indices = groups[(r.framework, prefix)]
        protected_siblings = [
            (prelim[j][0], prelim[j][2])
            for j in sibling_indices
            if j != idx and prelim[j][1] in protected_statuses
        ]
        if status == "_unclassified_static":
            status = "missing_guard" if protected_siblings else "unknown"

        anomaly = False
        anomaly_reason: str | None = None
        if status == "missing_guard" and protected_siblings:
            anomaly = True
            guard_examples = _dedupe([g for _, gs in protected_siblings for g in gs])[:3]
            sample = ", ".join(guard_examples) if guard_examples else "auth guards"
            anomaly_reason = (
                f"{len(protected_siblings)} sibling route(s) under {prefix} use {sample}, "
                "but this route has no detected guard"
            )

        risk_score = _compute_risk_score(status, r.method, r.path, r.has_input_validation, anomaly)
        results.append(
            {
                "method": r.method,
                "path": r.path,
                "file_path": r.file_path,
                "line": r.line,
                "handler": r.handler,
                "framework": r.framework,
                "guard_status": status,
                "guards": guards,
                "has_input_validation": r.has_input_validation,
                "risk_score": risk_score,
                "anomaly": anomaly,
                "anomaly_reason": anomaly_reason,
                "recommended_action": _recommended_action(status, anomaly, r.method),
            }
        )
    results.sort(
        key=lambda item: (
            -int(item["risk_score"]),
            item["file_path"],
            int(item["line"]),
            item["method"],
            item["path"],
        )
    )
    return results


# ---------------------------------------------------------------------------
# Python extractor (stdlib ast: FastAPI, Flask, Django)
# ---------------------------------------------------------------------------


def _py_dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_str(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _py_str_list(node: ast.expr | None) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        vals = [_py_str(e) for e in node.elts]
        return [v.upper() for v in vals if v]
    return []


def _py_extract_dep_guards(expr: ast.expr) -> tuple[list[str], list[str]]:
    guards: list[str] = []
    public_markers: list[str] = []
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            fn = _py_dotted(sub.func).split(".")[-1]
            if fn in {"Depends", "Security"} and sub.args:
                dep_arg = sub.args[0].func if isinstance(sub.args[0], ast.Call) else sub.args[0]
                target = _py_dotted(dep_arg)
                if not target:
                    continue
                if _is_public_symbol(target):
                    public_markers.append(f"{fn}({target})")
                    continue
                has_scopes = fn == "Security" and any(
                    kw.arg == "scopes"
                    and isinstance(kw.value, (ast.List, ast.Tuple))
                    and len(kw.value.elts) > 0
                    for kw in sub.keywords
                )
                if has_scopes:
                    guards.append(f"Security({target},scopes)")
                elif _classify_guard_symbol(target):
                    guards.append(target)
    return guards, public_markers


def _py_kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _py_has_fastapi_validation(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for arg in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs):
        ann = arg.annotation
        if ann is None:
            continue
        ann_str = ast.unparse(ann) if hasattr(ast, "unparse") else ""
        if any(tok in ann_str for tok in ("Body(", "Query(", "Path(", "Form(", "Field(")):
            return True
        base_name = ""
        if isinstance(ann, ast.Name):
            base_name = ann.id
        elif isinstance(ann, ast.Subscript) and isinstance(ann.value, ast.Name):
            if ann.value.id == "Annotated" and isinstance(ann.slice, ast.Tuple) and ann.slice.elts:
                first = ann.slice.elts[0]
                base_name = first.id if isinstance(first, ast.Name) else ""
                if any(tok in ann_str for tok in ("Body(", "Query(", "Path(", "Form(", "Field(")):
                    return True
        if base_name and base_name not in _PY_PRIMITIVE_TYPES and base_name[0].isupper():
            return True
    for default in (*fn_node.args.defaults, *fn_node.args.kw_defaults):
        if isinstance(default, ast.Call):
            cname = _py_dotted(default.func).split(".")[-1]
            if cname in {"Body", "Query", "Path", "Form", "Field"}:
                return True
    return False


def _py_body_guards_and_validation(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[list[str], bool]:
    guards: list[str] = []
    has_validation = False
    stack: list[ast.AST] = list(fn_node.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Call):
            dotted = _py_dotted(node.func)
            if _classify_guard_symbol(dotted):
                guards.append(dotted)
            if _PY_VALIDATION_RE.search(dotted):
                has_validation = True
        elif isinstance(node, ast.If):
            test_text = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
            if re.search(
                r"\b(?:not\s+)?(?:current_user|user)\.(?:is_admin|is_superuser|role|roles|permissions|tenant_id)\b",
                test_text,
            ):
                guards.append(f"if:{test_text[:48]}")
            elif re.search(r"\bnot\s+(?:current_user|is_authenticated)\b", test_text):
                guards.append("if_not_current_user")
        stack.extend(ast.iter_child_nodes(node))
    return guards, has_validation


def _py_router_prefix_and_guards(call: ast.Call) -> tuple[str, list[str], str]:
    callee = _py_dotted(call.func).split(".")[-1]
    prefix = ""
    guards: list[str] = []
    if callee in {"APIRouter", "FastAPI"}:
        p = _py_kwarg(call, "prefix")
        prefix = _py_str(p) or ""
        deps = _py_kwarg(call, "dependencies")
        if deps is not None:
            g, _ = _py_extract_dep_guards(deps)
            guards.extend(g)
        return prefix, guards, "fastapi"
    if callee == "Blueprint":
        p = _py_kwarg(call, "url_prefix")
        prefix = _py_str(p) or ""
        return prefix, guards, "flask"
    return "", [], ""


def _py_resolve_module_file(
    importer_file: str, module: str, level: int, py_files: set[str]
) -> str | None:
    importer_dir = PurePosixPath(importer_file).parent
    if level > 0:
        base = importer_dir
        for _ in range(level - 1):
            base = base.parent
        rel_mod = module.replace(".", "/") if module else ""
        candidates = [
            (base / rel_mod).as_posix() + ".py" if rel_mod else (base / "__init__.py").as_posix(),
            (base / rel_mod / "__init__.py").as_posix() if rel_mod else "",
        ]
        for cand in candidates:
            norm = cand.lstrip("./")
            if norm in py_files:
                return norm
        return None
    if not module:
        return None
    mod_path = module.replace(".", "/")
    suffixes = (f"{mod_path}.py", f"{mod_path}/__init__.py")
    matches = [
        f
        for f in py_files
        if f == suffixes[0]
        or f.endswith("/" + suffixes[0])
        or f == suffixes[1]
        or f.endswith("/" + suffixes[1])
    ]
    if len(matches) == 1:
        return matches[0]
    return None


def _extract_python_routes(
    rel_path: str,
    text: str,
    py_files: set[str],
) -> tuple[list[_RawRoute], dict[tuple[str, str], _PyRouterDef], list[_PyIncludeEdge]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], {}, []

    lines = text.splitlines()
    routers: dict[str, _PyRouterDef] = {}
    router_fw: dict[str, str] = {}
    router_before_guards: dict[str, list[str]] = {}
    imports: dict[str, tuple[str, str]] = {}  # alias -> (target_file, exported_name)
    includes: list[_PyIncludeEdge] = []
    routes: list[_RawRoute] = []
    local_fn_guards: dict[str, tuple[list[str], list[str], bool]] = {}

    # Pass 1: imports, router/blueprint declarations, before_request hooks, local fn guards
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            base_target = _py_resolve_module_file(rel_path, node.module or "", node.level, py_files)
            for alias in node.names:
                sub_mod = f"{node.module}.{alias.name}" if node.module else alias.name
                sub_target = _py_resolve_module_file(rel_path, sub_mod, node.level, py_files)
                if sub_target:
                    imports[alias.asname or alias.name] = (sub_target, alias.name)
                elif base_target:
                    imports[alias.asname or alias.name] = (base_target, alias.name)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            prefix, rguards, fw = _py_router_prefix_and_guards(node.value)
            if fw:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        routers[tgt.id] = _PyRouterDef(
                            var_name=tgt.id, prefix=prefix, guards=list(rguards)
                        )
                        router_fw[tgt.id] = fw
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
                owner = call.func.value.id
                attr = call.func.attr
                if attr == "before_request" and call.args:
                    arg_name = _py_dotted(call.args[0])
                    if _classify_guard_symbol(arg_name):
                        router_before_guards.setdefault(owner, []).append(arg_name)
                elif attr == "include_router" and call.args:
                    first = call.args[0]
                    target_info: tuple[str, str] | None = None
                    if isinstance(first, ast.Attribute) and isinstance(first.value, ast.Name):
                        mod = imports.get(first.value.id)
                        if mod:
                            target_info = (mod[0], first.attr)
                    elif isinstance(first, ast.Name):
                        mod = imports.get(first.id)
                        if mod:
                            target_info = (mod[0], mod[1])
                        elif first.id in routers:
                            target_info = (rel_path, first.id)
                    if target_info:
                        p = _py_str(_py_kwarg(call, "prefix")) or ""
                        inc_guards: list[str] = []
                        deps = _py_kwarg(call, "dependencies")
                        if deps is not None:
                            inc_guards, _ = _py_extract_dep_guards(deps)
                        includes.append(
                            _PyIncludeEdge(
                                importer_file=rel_path,
                                parent_var=owner,
                                target_file=target_info[0],
                                target_var=target_info[1],
                                prefix=p,
                                guards=inc_guards,
                            )
                        )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    if isinstance(dec.func.value, ast.Name) and dec.func.attr == "before_request":
                        bg, _ = _py_body_guards_and_validation(node)
                        if bg:
                            router_before_guards.setdefault(dec.func.value.id, []).extend(bg)
            dguards: list[str] = []
            dpub: list[str] = []
            for dec in node.decorator_list:
                name = _py_dotted(dec.func if isinstance(dec, ast.Call) else dec)
                if _is_public_symbol(name):
                    dpub.append(f"@{name.split('.')[-1]}")
                elif _classify_guard_symbol(name):
                    dguards.append(name.split(".")[-1])
            bguards, bval = _py_body_guards_and_validation(node)
            local_fn_guards[node.name] = (dguards + bguards, dpub, bval)

    # Pass 2: decorated functions, DRF classes, imperative add_url_rule / add_api_route, Django urlpatterns
    def _process_function(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        fn_guards: list[str] = []
        fn_pub: list[str] = []
        route_decs: list[tuple[ast.Call, str, str]] = []

        for dec in fn_node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            dotted = _py_dotted(target)
            tail = dotted.split(".")[-1]
            if _is_public_symbol(tail):
                fn_pub.append(f"@{tail}")
                continue
            if tail in _PY_ROUTE_METHODS and isinstance(dec, ast.Call):
                owner = _py_dotted(dec.func.value) if isinstance(dec.func, ast.Attribute) else ""
                route_decs.append((dec, owner, tail))
                continue
            if _classify_guard_symbol(dotted):
                fn_guards.append(dotted.split(".")[-1])

        if not route_decs:
            return

        # FastAPI Depends / Security from signature
        for default in (*fn_node.args.defaults, *fn_node.args.kw_defaults):
            if default is not None:
                dg, dp = _py_extract_dep_guards(default)
                fn_guards.extend(dg)
                fn_pub.extend(dp)
        for arg in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs):
            if arg.annotation is not None:
                ag, ap = _py_extract_dep_guards(arg.annotation)
                fn_guards.extend(ag)
                fn_pub.extend(ap)

        body_guards, body_val = _py_body_guards_and_validation(fn_node)
        fn_guards.extend(body_guards)
        has_val = body_val or _py_has_fastapi_validation(fn_node)

        for dec, owner, method_attr in route_decs:
            raw_sub = _py_str(dec.args[0]) if dec.args else ""
            is_dyn = bool(dec.args) and raw_sub is None
            subpath = "<dynamic>" if is_dyn else (raw_sub or "/")
            methods_kw = _py_kwarg(dec, "methods")
            if method_attr in {"route", "api_route"}:
                methods = _py_str_list(methods_kw) or ["GET"]
            else:
                methods = [method_attr.upper()]

            dec_guards: list[str] = []
            dec_pub: list[str] = []
            deps = _py_kwarg(dec, "dependencies")
            if deps is not None:
                dg, dp = _py_extract_dep_guards(deps)
                dec_guards.extend(dg)
                dec_pub.extend(dp)

            rdef = routers.get(owner)
            inherited = list(rdef.guards if rdef else []) + list(
                router_before_guards.get(owner, [])
            )
            fw = router_fw.get(owner) or ("flask" if method_attr == "route" else "fastapi")
            full_path = "<dynamic>" if is_dyn else _join_paths(rdef.prefix if rdef else "", subpath)

            if _has_public_comment(lines, dec.lineno, fn_node.lineno):
                dec_pub.append("comment:public")

            for method in methods:
                routes.append(
                    _RawRoute(
                        method=method,
                        path=full_path,
                        file_path=rel_path,
                        line=dec.lineno,
                        handler=fn_node.name,
                        framework=fw,
                        direct_guards=fn_guards + dec_guards,
                        inherited_guards=inherited,
                        public_markers=fn_pub + dec_pub,
                        has_input_validation=has_val,
                        is_dynamic=is_dyn,
                        router_var=owner,
                        raw_subpath=subpath,
                    )
                )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _process_function(node)
        elif isinstance(node, ast.ClassDef):
            base_names = {_py_dotted(b).split(".")[-1] for b in node.bases}
            is_drf = any(
                b
                in {
                    "APIView",
                    "GenericAPIView",
                    "ViewSet",
                    "ModelViewSet",
                    "ReadOnlyModelViewSet",
                    "View",
                }
                for b in base_names
            )
            if is_drf:
                cls_guards: list[str] = []
                cls_pub: list[str] = []
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name) and tgt.id == "permission_classes":
                                if isinstance(stmt.value, (ast.List, ast.Tuple)):
                                    for elt in stmt.value.elts:
                                        ename = _py_dotted(elt).split(".")[-1]
                                        if _is_public_symbol(ename):
                                            cls_pub.append(ename)
                                        elif _classify_guard_symbol(ename) or ename.endswith(
                                            "Permission"
                                        ):
                                            cls_guards.append(ename)
                for stmt in node.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if stmt.name in {
                            "get",
                            "post",
                            "put",
                            "patch",
                            "delete",
                            "head",
                            "options",
                        }:
                            bg, bval = _py_body_guards_and_validation(stmt)
                            pub = list(cls_pub)
                            if _has_public_comment(lines, stmt.lineno, stmt.lineno):
                                pub.append("comment:public")
                            routes.append(
                                _RawRoute(
                                    method=stmt.name.upper(),
                                    path=f"/{node.name.lower()}",
                                    file_path=rel_path,
                                    line=stmt.lineno,
                                    handler=f"{node.name}.{stmt.name}",
                                    framework="django",
                                    direct_guards=bg,
                                    inherited_guards=cls_guards,
                                    public_markers=pub,
                                    has_input_validation=bval,
                                )
                            )
        elif isinstance(node, ast.Assign):
            is_urlpatterns = any(
                isinstance(t, ast.Name) and t.id == "urlpatterns" for t in node.targets
            )
            if is_urlpatterns and isinstance(node.value, (ast.List, ast.Tuple)):
                for elt in node.value.elts:
                    if not isinstance(elt, ast.Call):
                        continue
                    cname = _py_dotted(elt.func).split(".")[-1]
                    if cname not in {"path", "re_path", "url"} or len(elt.args) < 2:
                        continue
                    if (
                        isinstance(elt.args[1], ast.Call)
                        and _py_dotted(elt.args[1].func).split(".")[-1] == "include"
                    ):
                        continue
                    raw_p = _py_str(elt.args[0])
                    is_dyn = raw_p is None
                    p = "<dynamic>" if is_dyn else _join_paths("", raw_p.lstrip("^").rstrip("$"))
                    handler_name = _py_dotted(elt.args[1]) or "<handler>"
                    local_info = local_fn_guards.get(handler_name.split(".")[-1])
                    dguards, dpub, dval = local_info if local_info else ([], [], False)
                    pub = list(dpub)
                    if _has_public_comment(lines, elt.lineno, elt.lineno):
                        pub.append("comment:public")
                    routes.append(
                        _RawRoute(
                            method="ANY",
                            path=p,
                            file_path=rel_path,
                            line=elt.lineno,
                            handler=handler_name,
                            framework="django",
                            direct_guards=dguards,
                            public_markers=pub,
                            has_input_validation=dval,
                            is_dynamic=is_dyn,
                        )
                    )
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Attribute) and call.func.attr in {
                "add_url_rule",
                "add_api_route",
            }:
                owner = _py_dotted(call.func.value)
                raw_p = _py_str(call.args[0]) if call.args else None
                is_dyn = raw_p is None
                rdef = routers.get(owner)
                full_p = "<dynamic>" if is_dyn else _join_paths(rdef.prefix if rdef else "", raw_p)
                methods = _py_str_list(_py_kwarg(call, "methods")) or ["GET"]
                handler = _py_dotted(call.args[1]) if len(call.args) > 1 else "<handler>"
                inherited = list(rdef.guards if rdef else []) + list(
                    router_before_guards.get(owner, [])
                )
                fw = "flask" if call.func.attr == "add_url_rule" else "fastapi"
                local_info = local_fn_guards.get(handler.split(".")[-1])
                dguards, dpub, dval = local_info if local_info else ([], [], False)
                deps = _py_kwarg(call, "dependencies")
                if deps is not None:
                    dg, dp = _py_extract_dep_guards(deps)
                    dguards = dguards + dg
                    dpub = dpub + dp
                if _has_public_comment(lines, call.lineno, call.lineno):
                    dpub = dpub + ["comment:public"]
                for m in methods:
                    routes.append(
                        _RawRoute(
                            method=m,
                            path=full_p,
                            file_path=rel_path,
                            line=call.lineno,
                            handler=handler,
                            framework=fw,
                            direct_guards=dguards,
                            inherited_guards=inherited,
                            public_markers=dpub,
                            has_input_validation=dval,
                            is_dynamic=is_dyn,
                            router_var=owner,
                            raw_subpath=raw_p or "",
                        )
                    )

    keyed_routers = {(rel_path, name): rdef for name, rdef in routers.items()}
    return routes, keyed_routers, includes


def _apply_py_include_edges(
    routes: list[_RawRoute],
    routers: dict[tuple[str, str], _PyRouterDef],
    edges: list[_PyIncludeEdge],
) -> None:
    if not edges:
        return
    # Propagate prefix and dependencies up to 3 hops (e.g. app -> api_router -> feature_router).
    edge_by_target: dict[tuple[str, str], _PyIncludeEdge] = {}
    for edge in edges:
        edge_by_target.setdefault((edge.target_file, edge.target_var), edge)

    def _resolve_chain(file_path: str, var_name: str) -> tuple[str, list[str]]:
        prefix_parts: list[str] = []
        guards: list[str] = []
        cur = (file_path, var_name)
        seen: set[tuple[str, str]] = set()
        for _ in range(4):
            if cur in seen:
                break
            seen.add(cur)
            edge = edge_by_target.get(cur)
            if edge is None:
                break
            if edge.prefix:
                prefix_parts.append(edge.prefix)
            if edge.guards:
                guards.extend(edge.guards)
            parent_def = routers.get((edge.importer_file, edge.parent_var))
            if parent_def:
                if parent_def.prefix:
                    prefix_parts.append(parent_def.prefix)
                if parent_def.guards:
                    guards.extend(parent_def.guards)
            cur = (edge.importer_file, edge.parent_var)
        prefix_parts.reverse()
        full_prefix = ""
        for part in prefix_parts:
            full_prefix = _join_paths(full_prefix, part)
        return ("" if full_prefix == "/" else full_prefix), guards

    for r in routes:
        if not r.router_var or r.framework != "fastapi":
            continue
        inc_prefix, inc_guards = _resolve_chain(r.file_path, r.router_var)
        if inc_prefix and not r.is_dynamic:
            r.path = _join_paths(inc_prefix, r.path)
        if inc_guards:
            r.inherited_guards.extend(inc_guards)


# ---------------------------------------------------------------------------
# TS/JS extractor (tree-sitter: Express, Fastify, Next.js, NestJS)
# ---------------------------------------------------------------------------


def _ts_unquote(node: Any) -> str | None:
    if node.type in {"string", "template_string"}:
        if node.type == "template_string" and any(
            c.type == "template_substitution" for c in node.named_children
        ):
            return None
        return _node_text(node).strip("'\"`")
    return None


def _ts_collect_comments(root: Any) -> dict[int, str]:
    comments: dict[int, str] = {}
    for node in _walk_ts(root):
        if node.type == "comment":
            ln = _node_line(node)
            comments[ln] = (comments.get(ln, "") + " " + _node_text(node)).strip()
    return comments


def _ts_has_public_comment(comments: dict[int, str], start_line: int, end_line: int) -> bool:
    for ln in range(max(1, start_line - 1), end_line + 1):
        txt = comments.get(ln, "")
        if txt and _PUBLIC_COMMENT_RE.search(txt):
            return True
    return False


def _ts_callee(call_node: Any) -> tuple[str, str, str]:
    fn = call_node.child_by_field_name("function")
    if fn is None:
        return "", "", ""
    if fn.type == "member_expression":
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        obj_txt = _node_text(obj).strip() if obj is not None else ""
        prop_txt = _node_text(prop).strip() if prop is not None else ""
        return f"{obj_txt}.{prop_txt}", obj_txt, prop_txt
    txt = _node_text(fn).strip()
    return txt, "", txt


def _ts_extract_guards_from_expr(node: Any) -> tuple[list[str], list[str]]:
    guards: list[str] = []
    pub: list[str] = []
    if node is None:
        return guards, pub
    if node.type in {"arrow_function", "function_expression", "function"}:
        return guards, pub
    if node.type == "object":
        for pair in node.named_children:
            if pair.type != "pair":
                continue
            key_n = pair.child_by_field_name("key")
            val_n = pair.child_by_field_name("value")
            key_txt = _node_text(key_n).strip("'\"`") if key_n is not None else ""
            if key_txt in {
                "preHandler",
                "onRequest",
                "preValidation",
                "middleware",
                "beforeHandler",
            }:
                g, p = _ts_extract_guards_from_expr(val_n)
                guards.extend(g)
                pub.extend(p)
        return guards, pub
    if node.type == "array":
        for elt in node.named_children:
            g, p = _ts_extract_guards_from_expr(elt)
            guards.extend(g)
            pub.extend(p)
        return guards, pub
    if node.type == "call_expression":
        full, _, tail = _ts_callee(node)
        if _is_public_symbol(tail) or _is_public_symbol(full):
            pub.append(full or tail)
        elif _classify_guard_symbol(full) or _classify_guard_symbol(tail):
            guards.append(full or tail)
        args = node.child_by_field_name("arguments")
        if args is not None:
            for arg in args.named_children:
                if arg.type in {"identifier", "member_expression", "call_expression"}:
                    ag, ap = _ts_extract_guards_from_expr(arg)
                    guards.extend(ag)
                    pub.extend(ap)
        return guards, pub
    txt = _node_text(node).strip()
    if txt:
        if _is_public_symbol(txt):
            pub.append(txt)
        elif _classify_guard_symbol(txt):
            guards.append(txt)
    return guards, pub


def _ts_body_guards_and_validation(node: Any) -> tuple[list[str], bool]:
    guards: list[str] = []
    has_validation = False
    if node is None:
        return guards, has_validation
    txt = _node_text(node)
    if _JS_VALIDATION_RE.search(txt):
        has_validation = True
    for sub in _walk_ts(node):
        if sub.type == "call_expression":
            full, _, tail = _ts_callee(sub)
            if _classify_guard_symbol(full) or _classify_guard_symbol(tail):
                guards.append(full or tail)
        elif sub.type == "if_statement":
            cond = sub.child_by_field_name("condition")
            if cond is not None:
                ctext = _node_text(cond)
                if re.search(r"!\s*(?:req|request|ctx)\.(?:user|session|auth)\b", ctext):
                    guards.append("if_no_req_user")
                elif re.search(
                    r"(?:req|request|user)\.(?:role|roles|isAdmin|permissions|tenantId)\b", ctext
                ):
                    guards.append("if_role_check")
    return guards, has_validation


def _ts_next_route_path(rel_path: str) -> tuple[str, str] | None:
    match = _NEXT_ROUTE_RE.search(rel_path.replace("\\", "/"))
    if not match:
        return None
    pages_rest = match.group("pages_rest")
    if pages_rest is not None:
        parts = [
            p for p in pages_rest.split("/") if p and not (p.startswith("(") and p.endswith(")"))
        ]
        if parts and parts[-1] == "index":
            parts = parts[:-1]
        return "pages/api", _join_paths("/api", "/".join(parts))
    app_rest = (match.group("app_rest") or "").rstrip("/")
    parts = [p for p in app_rest.split("/") if p and not (p.startswith("(") and p.endswith(")"))]
    return "app", _join_paths("", "/".join(parts))


def _ts_extract_decorators(node: Any) -> list[tuple[str, str, int, list[Any]]]:
    out: list[tuple[str, str, int, list[Any]]] = []
    for child in node.children:
        if child.type == "decorator":
            line = _node_line(child)
            inner = next((c for c in child.named_children), None)
            if inner is None:
                continue
            if inner.type == "call_expression":
                full, _, tail = _ts_callee(inner)
                args_n = inner.child_by_field_name("arguments")
                args = list(args_n.named_children) if args_n is not None else []
                out.append((tail, full, line, args))
            else:
                name = _node_text(inner).strip()
                out.append((name.split(".")[-1], name, line, []))
    return out


def _extract_js_ts_routes(rel_path: str, text: str, language: str) -> list[_RawRoute]:
    parser = _get_ts_parser(language)
    if parser is None:
        return []
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    comments = _ts_collect_comments(root)
    routes: list[_RawRoute] = []

    # 1) Next.js App Router / Pages API
    next_info = _ts_next_route_path(rel_path)
    if next_info is not None:
        kind, next_path = next_info
        for node in root.named_children:
            if node.type != "export_statement":
                continue
            is_default = any(c.type == "default" for c in node.children)
            if kind == "pages/api" and is_default:
                line = _node_line(node)
                guards, val = _ts_body_guards_and_validation(node)
                pub = ["comment:public"] if _ts_has_public_comment(comments, line, line) else []
                routes.append(
                    _RawRoute(
                        method="ANY",
                        path=next_path,
                        file_path=rel_path,
                        line=line,
                        handler="default",
                        framework="nextjs",
                        direct_guards=guards,
                        public_markers=pub,
                        has_input_validation=val,
                    )
                )
                continue
            decl = node.child_by_field_name("declaration")
            if decl is None:
                continue
            if decl.type == "function_declaration":
                name_n = decl.child_by_field_name("name")
                name = _node_text(name_n) if name_n is not None else ""
                if name in _NEXT_HTTP_HANDLERS:
                    line = _node_line(decl)
                    guards, val = _ts_body_guards_and_validation(decl)
                    pub = ["comment:public"] if _ts_has_public_comment(comments, line, line) else []
                    routes.append(
                        _RawRoute(
                            method=name,
                            path=next_path,
                            file_path=rel_path,
                            line=line,
                            handler=name,
                            framework="nextjs",
                            direct_guards=guards,
                            public_markers=pub,
                            has_input_validation=val,
                        )
                    )
            elif decl.type == "lexical_declaration":
                for var in decl.named_children:
                    if var.type != "variable_declarator":
                        continue
                    name_n = var.child_by_field_name("name")
                    val_n = var.child_by_field_name("value")
                    name = _node_text(name_n) if name_n is not None else ""
                    if name in _NEXT_HTTP_HANDLERS and val_n is not None:
                        line = _node_line(var)
                        wg, wp = (
                            _ts_extract_guards_from_expr(val_n)
                            if val_n.type == "call_expression"
                            else ([], [])
                        )
                        bg, bval = _ts_body_guards_and_validation(val_n)
                        pub = wp + (
                            ["comment:public"]
                            if _ts_has_public_comment(comments, line, line)
                            else []
                        )
                        routes.append(
                            _RawRoute(
                                method=name,
                                path=next_path,
                                file_path=rel_path,
                                line=line,
                                handler=name,
                                framework="nextjs",
                                direct_guards=wg + bg,
                                public_markers=pub,
                                has_input_validation=bval,
                            )
                        )
        if routes:
            return routes

    # 2) NestJS controllers
    for node in _walk_ts(root):
        if node.type != "class_declaration":
            continue
        cls_decs = _ts_extract_decorators(node)
        ctrl_dec = next((d for d in cls_decs if d[0] == "Controller"), None)
        if ctrl_dec is None and node.parent is not None and node.parent.type == "export_statement":
            cls_decs = _ts_extract_decorators(node.parent)
            ctrl_dec = next((d for d in cls_decs if d[0] == "Controller"), None)
        if ctrl_dec is None:
            continue
        base_prefix = _ts_unquote(ctrl_dec[3][0]) or "" if ctrl_dec[3] else ""
        cls_guards: list[str] = []
        cls_pub: list[str] = []
        for tail, _, _, args in cls_decs:
            if _is_public_symbol(tail):
                cls_pub.append(f"@{tail}")
            elif tail in {"UseGuards", "Roles", "Permissions"} or _classify_guard_symbol(tail):
                if args:
                    for a in args:
                        cls_guards.append(f"{tail}({_node_text(a)})")
                else:
                    cls_guards.append(tail)
        body = node.child_by_field_name("body")
        if body is None:
            continue
        pending_decs: list[tuple[str, str, int, list[Any]]] = []
        for member in body.named_children:
            if member.type == "decorator":
                # Some tree-sitter grammars attach decorators as sibling nodes in class_body.
                inner = next((c for c in member.named_children), None)
                if inner is not None:
                    if inner.type == "call_expression":
                        full, _, tail = _ts_callee(inner)
                        args_n = inner.child_by_field_name("arguments")
                        args = list(args_n.named_children) if args_n is not None else []
                        pending_decs.append((tail, full, _node_line(member), args))
                    else:
                        nm = _node_text(inner).strip()
                        pending_decs.append((nm.split(".")[-1], nm, _node_line(member), []))
                continue
            if member.type != "method_definition":
                pending_decs = []
                continue
            m_decs = pending_decs + _ts_extract_decorators(member)
            pending_decs = []
            m_name_n = member.child_by_field_name("name")
            m_name = _node_text(m_name_n) if m_name_n is not None else "<method>"
            m_guards: list[str] = []
            m_pub = list(cls_pub)
            m_routes: list[tuple[str, str, int, bool]] = []
            for tail, _, dline, args in m_decs:
                if _is_public_symbol(tail):
                    m_pub.append(f"@{tail}")
                elif tail in {"UseGuards", "Roles", "Permissions"} or _classify_guard_symbol(tail):
                    if args:
                        for a in args:
                            m_guards.append(f"{tail}({_node_text(a)})")
                    else:
                        m_guards.append(tail)
                elif tail in {"Get", "Post", "Put", "Delete", "Patch", "Head", "Options", "All"}:
                    sub = ""
                    is_dyn = False
                    if args:
                        unq = _ts_unquote(args[0])
                        if unq is None:
                            is_dyn = True
                            sub = "<dynamic>"
                        else:
                            sub = unq
                    m_routes.append((tail.upper() if tail != "All" else "ANY", sub, dline, is_dyn))
            if not m_routes:
                continue
            bg, bval = _ts_body_guards_and_validation(member)
            member_txt = _node_text(member)
            if (
                "@Body(" in member_txt
                or "ValidationPipe" in member_txt
                or "ParseIntPipe" in member_txt
            ):
                bval = True
            for method, sub, dline, is_dyn in m_routes:
                pub = list(m_pub)
                if _ts_has_public_comment(comments, dline, _node_line(member)):
                    pub.append("comment:public")
                routes.append(
                    _RawRoute(
                        method=method,
                        path="<dynamic>" if is_dyn else _join_paths(base_prefix, sub),
                        file_path=rel_path,
                        line=dline,
                        handler=m_name,
                        framework="nestjs",
                        direct_guards=m_guards + bg,
                        inherited_guards=list(cls_guards),
                        public_markers=pub,
                        has_input_validation=bval,
                        is_dynamic=is_dyn,
                    )
                )

    # 3) Express / Fastify imperative route registrations
    mw_hooks: list[tuple[str, str, int, list[str]]] = []  # (owner, prefix, line, guards)
    for node in _walk_ts(root):
        if node.type != "call_expression":
            continue
        _, obj, prop = _ts_callee(node)
        args_n = node.child_by_field_name("arguments")
        args = list(args_n.named_children) if args_n is not None else []
        if not args or not obj:
            continue
        if prop in {"use", "addHook"}:
            if prop == "addHook":
                hook_name = _ts_unquote(args[0]) or ""
                if hook_name not in {"onRequest", "preHandler", "preValidation"}:
                    continue
                g: list[str] = []
                for a in args[1:]:
                    ag, _ = _ts_extract_guards_from_expr(a)
                    g.extend(ag)
                if g:
                    mw_hooks.append((obj, "", _node_line(node), g))
                continue
            first_path = _ts_unquote(args[0])
            prefix = first_path if first_path is not None else ""
            mw_args = args[1:] if first_path is not None else args
            g = []
            for a in mw_args:
                ag, _ = _ts_extract_guards_from_expr(a)
                g.extend(ag)
            if g:
                mw_hooks.append((obj, prefix, _node_line(node), g))

    seen_calls: set[tuple[int, str, str]] = set()
    for node in _walk_ts(root):
        if node.type != "call_expression":
            continue
        _, obj, prop = _ts_callee(node)
        args_n = node.child_by_field_name("arguments")
        args = list(args_n.named_children) if args_n is not None else []
        if not obj or not args:
            continue
        line = _node_line(node)

        # Fastify .route({ method, url, preHandler, schema, handler })
        if prop == "route" and args[0].type == "object":
            opts = args[0]
            method = "ANY"
            url = ""
            is_dyn = False
            guards: list[str] = []
            pub: list[str] = []
            has_val = False
            handler_name = "<handler>"
            for pair in opts.named_children:
                if pair.type != "pair":
                    continue
                k = _node_text(pair.child_by_field_name("key")).strip("'\"`")
                v = pair.child_by_field_name("value")
                if v is None:
                    continue
                if k == "method":
                    mv = _ts_unquote(v)
                    method = mv.upper() if mv else "ANY"
                elif k in {"url", "path"}:
                    uv = _ts_unquote(v)
                    if uv is None:
                        is_dyn = True
                        url = "<dynamic>"
                    else:
                        url = uv
                elif k in {"preHandler", "onRequest", "preValidation"}:
                    g, p = _ts_extract_guards_from_expr(v)
                    guards.extend(g)
                    pub.extend(p)
                elif k == "schema":
                    has_val = True
                elif k == "handler":
                    bg, bv = _ts_body_guards_and_validation(v)
                    guards.extend(bg)
                    has_val = has_val or bv
                    if v.type == "identifier":
                        handler_name = _node_text(v)
            inherited = [
                g
                for hook_obj, hook_prefix, hook_line, hook_guards in mw_hooks
                if hook_obj == obj
                and hook_line <= line
                and (not hook_prefix or url.startswith(hook_prefix))
                for g in hook_guards
            ]
            if _ts_has_public_comment(comments, line, line):
                pub.append("comment:public")
            routes.append(
                _RawRoute(
                    method=method,
                    path=url or "/",
                    file_path=rel_path,
                    line=line,
                    handler=handler_name,
                    framework="fastify",
                    direct_guards=guards,
                    inherited_guards=inherited,
                    public_markers=pub,
                    has_input_validation=has_val,
                    is_dynamic=is_dyn,
                )
            )
            continue

        if prop not in _JS_ROUTE_METHODS:
            continue
        # Handle chained router.route("/path").get(...)
        route_path: str | None = None
        base_obj = obj
        if obj.endswith(")") and ".route(" in obj:
            fn_node = node.child_by_field_name("function")
            if fn_node is not None and fn_node.type == "member_expression":
                route_call = fn_node.child_by_field_name("object")
                if route_call is not None and route_call.type == "call_expression":
                    _, inner_obj, inner_prop = _ts_callee(route_call)
                    if inner_prop == "route":
                        r_args_n = route_call.child_by_field_name("arguments")
                        r_args = list(r_args_n.named_children) if r_args_n is not None else []
                        if r_args:
                            route_path = _ts_unquote(r_args[0])
                            base_obj = inner_obj
                            mw_and_handler = args
                            is_dyn = route_path is None
                        else:
                            continue
                    else:
                        continue
                else:
                    continue
            else:
                continue
        else:
            # Skip non-router calls like map.get("key") or axios.get(url) when no handler arg.
            if len(args) < 2:
                continue
            first_is_str = args[0].type in {"string", "template_string"}
            if not first_is_str:
                continue
            if not re.search(r"(?:app|router|route|server|fastify|api|express)", obj, re.I):
                continue
            route_path = _ts_unquote(args[0])
            is_dyn = route_path is None
            mw_and_handler = args[1:]

        full_path = "<dynamic>" if is_dyn else _join_paths("", route_path or "/")
        method = "ANY" if prop == "all" else prop.upper()
        key = (line, method, full_path)
        if key in seen_calls:
            continue
        seen_calls.add(key)

        guards = []
        pub = []
        has_val = False
        fw = "fastify" if "fastify" in base_obj.lower() else "express"
        handler_name = "<handler>"
        if mw_and_handler:
            last = mw_and_handler[-1]
            if last.type == "identifier":
                handler_name = _node_text(last)
            elif last.type == "call_expression":
                _, _, ltail = _ts_callee(last)
                handler_name = ltail or "<handler>"
            for arg in mw_and_handler:
                if arg.type == "object":
                    txt_arg = _node_text(arg)
                    if "schema" in txt_arg:
                        has_val = True
                        fw = "fastify"
                    ag, ap = _ts_extract_guards_from_expr(arg)
                    guards.extend(ag)
                    pub.extend(ap)
                elif arg.type in {"arrow_function", "function_expression", "function"}:
                    bg, bv = _ts_body_guards_and_validation(arg)
                    guards.extend(bg)
                    has_val = has_val or bv
                else:
                    ag, ap = _ts_extract_guards_from_expr(arg)
                    guards.extend(ag)
                    pub.extend(ap)

        inherited = [
            g
            for hook_obj, hook_prefix, hook_line, hook_guards in mw_hooks
            if hook_obj == base_obj
            and hook_line <= line
            and (not hook_prefix or (not is_dyn and full_path.startswith(hook_prefix)))
            for g in hook_guards
        ]
        if _ts_has_public_comment(comments, line, line):
            pub.append("comment:public")
        routes.append(
            _RawRoute(
                method=method,
                path=full_path,
                file_path=rel_path,
                line=line,
                handler=handler_name,
                framework=fw,
                direct_guards=guards,
                inherited_guards=inherited,
                public_markers=pub,
                has_input_validation=has_val,
                is_dynamic=is_dyn,
            )
        )

    return routes


# ---------------------------------------------------------------------------
# Go extractor (tree-sitter: Gin, Echo, Chi, net/http)
# ---------------------------------------------------------------------------


def _go_unquote(node: Any) -> str | None:
    if node.type in {"interpreted_string_literal", "raw_string_literal"}:
        return _node_text(node).strip('"`')
    return None


def _go_extract_guards(node: Any) -> tuple[list[str], list[str]]:
    guards: list[str] = []
    pub: list[str] = []
    if node is None:
        return guards, pub
    if node.type == "func_literal":
        for sub in _walk_ts(node):
            if sub.type == "call_expression":
                fn = sub.child_by_field_name("function")
                ftxt = _node_text(fn).strip() if fn is not None else ""
                if ftxt and _classify_guard_symbol(ftxt):
                    guards.append(ftxt)
        return _dedupe(guards), pub
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        ftxt = _node_text(fn).strip() if fn is not None else ""
        if _is_public_symbol(ftxt):
            pub.append(ftxt)
        elif _classify_guard_symbol(ftxt):
            guards.append(ftxt)
        args_n = node.child_by_field_name("arguments")
        if args_n is not None:
            for a in args_n.named_children:
                ag, ap = _go_extract_guards(a)
                guards.extend(ag)
                pub.extend(ap)
        return _dedupe(guards), pub
    txt = _node_text(node).strip()
    if _is_public_symbol(txt):
        pub.append(txt)
    elif _classify_guard_symbol(txt):
        guards.append(txt)
    return _dedupe(guards), pub


def _go_fn_params(fn_node: Any) -> list[str]:
    params_n = fn_node.child_by_field_name("parameters")
    if params_n is None:
        return []
    names: list[str] = []
    for param in params_n.named_children:
        if param.type != "parameter_declaration":
            continue
        pnames = param.children_by_field_name("name")
        if pnames:
            for pn in pnames:
                names.append(_node_text(pn).strip())
        else:
            names.append("")
    return names


def _go_route_framework(sel: str, owner: str, *, is_echo_file: bool, is_gin_file: bool) -> str:
    if sel.isupper():
        if is_echo_file and not is_gin_file:
            return "echo"
        if is_gin_file:
            return "gin"
        if "echo" in owner.lower():
            return "echo"
        return "gin"
    return "echo" if is_echo_file or "echo" in owner.lower() else "chi"


_GO_SCOPE_NODE_TYPES = frozenset(
    {
        "block",
        "if_statement",
        "for_statement",
        "expression_switch_statement",
        "type_switch_statement",
        "expression_case",
        "type_case",
        "default_case",
        "select_statement",
        "communication_case",
        "func_literal",
    }
)
_GO_MAX_MOUNT_DEPTH = 3
_GO_MAX_MOUNT_VARIANTS = 8


def _go_visible_group_state(
    scope: dict[str, _GoGroupInfo], var_name: str, at_line: int
) -> tuple[str, list[str], int]:
    info = scope.get(var_name)
    if info is None:
        return "", [], -1
    hook_guards = [g for h_line, h_gs in info.use_hooks if h_line <= at_line for g in h_gs]
    return info.prefix, _dedupe(info.guards + hook_guards), info.origin_param_index


def _extract_go_routes(rel_path: str, text: str) -> tuple[list[_RawRoute], list[_GoGroupMountEdge]]:
    parser = _get_ts_parser("go")
    if parser is None:
        return [], []
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    comments = _ts_collect_comments(root)
    pkg_dir = PurePosixPath(rel_path).parent.as_posix()
    routes: list[_RawRoute] = []
    mount_edges: list[_GoGroupMountEdge] = []
    non_mount_methods = _GO_ROUTE_METHODS | {"Group", "Use", "Handle", "HandleFunc", "With"}

    # Detect Echo vs Gin markers via AST (ignoring comments/string literals) and collect handler info.
    is_echo_file = False
    is_gin_file = False
    fn_info: dict[str, tuple[list[str], bool]] = {}
    for node in _walk_ts(root):
        if node.type == "import_spec":
            spec_txt = _node_text(node)
            if "labstack/echo" in spec_txt:
                is_echo_file = True
            elif "gin-gonic/gin" in spec_txt:
                is_gin_file = True
        elif node.type == "pointer_type":
            if re.fullmatch(r"\*\s*echo\.(?:Echo|Group)", _node_text(node).strip()):
                is_echo_file = True
        elif node.type in {"function_declaration", "method_declaration"}:
            name_n = node.child_by_field_name("name")
            body_n = node.child_by_field_name("body")
            if name_n is not None and body_n is not None:
                btxt = _node_text(body_n)
                val = bool(_GO_VALIDATION_RE.search(btxt))
                gs: list[str] = []
                for sub in _walk_ts(body_n):
                    if sub.type == "call_expression":
                        fn_txt = _node_text(sub.child_by_field_name("function")).strip()
                        if _classify_guard_symbol(fn_txt):
                            gs.append(fn_txt)
                fn_info[_node_text(name_n)] = (gs, val)

    for fn_node in root.named_children:
        if fn_node.type not in {"function_declaration", "method_declaration"}:
            continue
        name_n = fn_node.child_by_field_name("name")
        body_n = fn_node.child_by_field_name("body")
        if body_n is None:
            continue
        enclosing_kind = "method" if fn_node.type == "method_declaration" else "func"
        enclosing_fn = _node_text(name_n).strip() if name_n is not None else ""
        params = _go_fn_params(fn_node)
        init_scope: dict[str, _GoGroupInfo] = {
            p: _GoGroupInfo(prefix="", origin_param_index=idx) for idx, p in enumerate(params) if p
        }

        def _visit(
            node: Any,
            scope: dict[str, _GoGroupInfo],
            *,
            _enclosing_kind: str = enclosing_kind,
            _enclosing_fn: str = enclosing_fn,
            _pkg_dir: str = pkg_dir,
            _is_echo_file: bool = is_echo_file,
            _is_gin_file: bool = is_gin_file,
        ) -> None:
            if node.type in _GO_SCOPE_NODE_TYPES:
                inner_scope = dict(scope)
                if node.type == "func_literal":
                    for pname in _go_fn_params(node):
                        if pname:
                            inner_scope.pop(pname, None)
                for child in node.named_children:
                    _visit(child, inner_scope)
                return

            if node.type == "var_spec":
                for name_node in node.children_by_field_name("name"):
                    scope.pop(_node_text(name_node).strip(), None)
                for child in node.named_children:
                    _visit(child, scope)
                return

            if node.type == "range_clause":
                left = node.child_by_field_name("left")
                if left is not None:
                    for lhs_node in left.named_children:
                        scope.pop(_node_text(lhs_node).strip(), None)
                right = node.child_by_field_name("right")
                if right is not None:
                    _visit(right, scope)
                return

            line = _node_line(node)
            if node.type == "short_var_declaration":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    return
                call = next((c for c in right.named_children if c.type == "call_expression"), None)
                fn = call.child_by_field_name("function") if call is not None else None
                if (
                    call is not None
                    and fn is not None
                    and fn.type == "selector_expression"
                    and _node_text(fn.child_by_field_name("field")) == "Group"
                ):
                    parent_var = _node_text(fn.child_by_field_name("operand")).strip()
                    args_n = call.child_by_field_name("arguments")
                    args = list(args_n.named_children) if args_n is not None else []
                    sub_prefix = _go_unquote(args[0]) or "" if args else ""
                    parent_prefix, parent_guards, parent_param_idx = _go_visible_group_state(
                        scope, parent_var, line
                    )
                    g_guards = list(parent_guards)
                    for a in args[1:]:
                        ag, _ = _go_extract_guards(a)
                        g_guards.extend(ag)
                    joined = _join_paths(parent_prefix, sub_prefix)
                    lhs_nodes = list(left.named_children)
                    if lhs_nodes:
                        lhs_var = _node_text(lhs_nodes[0]).strip()
                        if lhs_var:
                            scope[lhs_var] = _GoGroupInfo(
                                prefix="" if joined == "/" else joined,
                                guards=_dedupe(g_guards),
                                origin_param_index=parent_param_idx,
                            )
                        for extra in lhs_nodes[1:]:
                            scope.pop(_node_text(extra).strip(), None)
                    return

                _visit(right, scope)
                for lhs_node in left.named_children:
                    scope.pop(_node_text(lhs_node).strip(), None)
                return

            if node.type != "call_expression":
                for child in node.named_children:
                    _visit(child, scope)
                return

            fn = node.child_by_field_name("function")
            if fn is None:
                return
            args_n = node.child_by_field_name("arguments")
            args = list(args_n.named_children) if args_n is not None else []
            if not args:
                for child in node.named_children:
                    _visit(child, scope)
                return

            if fn.type == "identifier":
                callee_name = _node_text(fn).strip()
                for idx, arg in enumerate(args):
                    if arg.type != "identifier":
                        continue
                    arg_name = _node_text(arg).strip()
                    if arg_name not in scope:
                        continue
                    g_prefix, g_guards, origin_idx = _go_visible_group_state(scope, arg_name, line)
                    mount_edges.append(
                        _GoGroupMountEdge(
                            pkg_dir=_pkg_dir,
                            callee_kind="func",
                            callee_name=callee_name,
                            arg_index=idx,
                            prefix=g_prefix,
                            guards=g_guards,
                            source_fn_kind=_enclosing_kind if origin_idx >= 0 else "",
                            source_fn_name=_enclosing_fn if origin_idx >= 0 else "",
                            source_param_index=origin_idx,
                        )
                    )
                for a in args:
                    _visit(a, scope)
                return

            if fn.type != "selector_expression":
                for child in node.named_children:
                    _visit(child, scope)
                return
            owner_n = fn.child_by_field_name("operand")
            sel_n = fn.child_by_field_name("field")
            if owner_n is None or sel_n is None:
                return
            owner = _node_text(owner_n).strip()
            sel = _node_text(sel_n).strip()

            if sel == "Use":
                gs: list[str] = []
                for a in args:
                    ag, _ = _go_extract_guards(a)
                    gs.extend(ag)
                if gs:
                    info = scope.get(owner)
                    if info is None:
                        info = _GoGroupInfo(prefix="", origin_param_index=-1)
                        scope[owner] = info
                    info.use_hooks.append((line, _dedupe(gs)))
                return

            inline_guards: list[str] = []
            # Chi r.With(authMw).Get("/x", handler)
            if owner_n.type == "call_expression":
                inner_fn = owner_n.child_by_field_name("function")
                if inner_fn is not None and inner_fn.type == "selector_expression":
                    if _node_text(inner_fn.child_by_field_name("field")) == "With":
                        w_args_n = owner_n.child_by_field_name("arguments")
                        if w_args_n is not None:
                            for wa in w_args_n.named_children:
                                wg, _ = _go_extract_guards(wa)
                                inline_guards.extend(wg)
                        owner = _node_text(inner_fn.child_by_field_name("operand")).strip()

            if sel in _GO_ROUTE_METHODS:
                raw_p = _go_unquote(args[0])
                is_dyn = raw_p is None
                prefix, inherited, origin_idx = _go_visible_group_state(scope, owner, line)
                full_p = "<dynamic>" if is_dyn else _join_paths(prefix, raw_p or "/")
                method = "ANY" if sel == "Any" else sel.upper()
                fw = _go_route_framework(
                    sel, owner, is_echo_file=_is_echo_file, is_gin_file=_is_gin_file
                )
                guards = list(inline_guards)
                pub: list[str] = []
                has_val = False
                handler_name = "<handler>"
                for a in args[1:]:
                    if a.type == "func_literal":
                        btxt = _node_text(a)
                        has_val = has_val or bool(_GO_VALIDATION_RE.search(btxt))
                        for sub in _walk_ts(a):
                            if sub.type == "call_expression":
                                cf = _node_text(sub.child_by_field_name("function")).strip()
                                if _classify_guard_symbol(cf):
                                    guards.append(cf)
                    else:
                        ag, ap = _go_extract_guards(a)
                        guards.extend(ag)
                        pub.extend(ap)
                        h_key = _node_text(a).strip().split(".")[-1]
                        if h_key in fn_info:
                            fg, fval = fn_info[h_key]
                            guards.extend(fg)
                            has_val = has_val or fval
                            handler_name = _node_text(a).strip()
                        elif handler_name == "<handler>":
                            handler_name = _node_text(a).strip()
                if _ts_has_public_comment(comments, line, line):
                    pub.append("comment:public")
                routes.append(
                    _RawRoute(
                        method=method,
                        path=full_p,
                        file_path=rel_path,
                        line=line,
                        handler=handler_name,
                        framework=fw,
                        direct_guards=guards,
                        inherited_guards=inherited,
                        public_markers=pub,
                        has_input_validation=has_val,
                        is_dynamic=is_dyn,
                        go_pkg_dir=_pkg_dir if origin_idx >= 0 else "",
                        go_fn_kind=_enclosing_kind if origin_idx >= 0 else "",
                        go_enclosing_fn=_enclosing_fn if origin_idx >= 0 else "",
                        go_param_index=origin_idx,
                    )
                )
            elif sel in {"Handle", "HandleFunc"} and len(args) >= 2:
                raw_p = _go_unquote(args[0])
                is_dyn = raw_p is None
                method = "ANY"
                path_part = "<dynamic>" if is_dyn else raw_p
                if not is_dyn and " " in raw_p:
                    first, rest = raw_p.split(" ", 1)
                    if first.upper() in _HTTP_METHODS:
                        method = first.upper()
                        path_part = rest.strip()
                if not is_dyn:
                    path_part = _join_paths("", path_part)
                guards = list(inline_guards)
                pub = []
                has_val = False
                h_node = args[1]
                handler_name = _node_text(h_node).strip()
                if h_node.type == "func_literal":
                    btxt = _node_text(h_node)
                    has_val = bool(_GO_VALIDATION_RE.search(btxt))
                    handler_name = "<handler>"
                else:
                    ag, ap = _go_extract_guards(h_node)
                    guards.extend(ag)
                    pub.extend(ap)
                    h_key = handler_name.split(".")[-1]
                    if h_key in fn_info:
                        fg, fval = fn_info[h_key]
                        guards.extend(fg)
                        has_val = fval
                if _ts_has_public_comment(comments, line, line):
                    pub.append("comment:public")
                routes.append(
                    _RawRoute(
                        method=method,
                        path=path_part,
                        file_path=rel_path,
                        line=line,
                        handler=handler_name[:80],
                        framework="net/http",
                        direct_guards=guards,
                        public_markers=pub,
                        has_input_validation=has_val,
                        is_dynamic=is_dyn,
                    )
                )
            elif sel not in non_mount_methods:
                for idx, arg in enumerate(args):
                    if arg.type != "identifier":
                        continue
                    arg_name = _node_text(arg).strip()
                    if arg_name not in scope:
                        continue
                    g_prefix, g_guards, origin_idx = _go_visible_group_state(scope, arg_name, line)
                    mount_edges.append(
                        _GoGroupMountEdge(
                            pkg_dir=_pkg_dir,
                            callee_kind="method",
                            callee_name=sel,
                            arg_index=idx,
                            prefix=g_prefix,
                            guards=g_guards,
                            source_fn_kind=_enclosing_kind if origin_idx >= 0 else "",
                            source_fn_name=_enclosing_fn if origin_idx >= 0 else "",
                            source_param_index=origin_idx,
                        )
                    )
                for a in args:
                    _visit(a, scope)

        _visit(body_n, init_scope)

    return routes, mount_edges


def _apply_go_group_mounts(
    routes: list[_RawRoute],
    edges: list[_GoGroupMountEdge],
) -> None:
    if not edges:
        return
    edges_by_target: dict[tuple[str, str, str, int], list[_GoGroupMountEdge]] = {}
    seen_edges: dict[tuple[str, str, str, int], set[tuple[Any, ...]]] = {}
    for edge in edges:
        key = (edge.pkg_dir, edge.callee_kind, edge.callee_name, edge.arg_index)
        sig = (
            edge.prefix,
            tuple(sorted(_dedupe(edge.guards))),
            edge.source_fn_kind,
            edge.source_fn_name,
            edge.source_param_index,
        )
        bucket = seen_edges.setdefault(key, set())
        if sig not in bucket:
            bucket.add(sig)
            edges_by_target.setdefault(key, []).append(edge)

    def _resolve_chains(
        pkg_dir: str, fn_kind: str, fn_name: str, param_index: int
    ) -> list[tuple[str, list[str]]]:
        results: list[tuple[str, list[str]]] = []
        seen_results: set[tuple[str, tuple[str, ...]]] = set()

        def _record(prefix: str, guards: list[str]) -> None:
            norm_prefix = "" if prefix == "/" else prefix
            deduped_guards = _dedupe(guards)
            sig = (norm_prefix, tuple(sorted(deduped_guards)))
            if sig not in seen_results and len(results) < _GO_MAX_MOUNT_VARIANTS:
                seen_results.add(sig)
                results.append((norm_prefix, deduped_guards))

        def _dfs(
            cur: tuple[str, str, str, int],
            acc_prefix: str,
            acc_guards: list[str],
            depth: int,
            path_seen: frozenset[tuple[str, str, str, int]],
        ) -> None:
            if len(results) >= _GO_MAX_MOUNT_VARIANTS:
                return
            incoming = edges_by_target.get(cur)
            if not incoming or depth >= _GO_MAX_MOUNT_DEPTH:
                if depth > 0:
                    _record(acc_prefix, acc_guards)
                return
            for edge in incoming:
                if len(results) >= _GO_MAX_MOUNT_VARIANTS:
                    return
                next_prefix = _join_paths(edge.prefix, acc_prefix) if edge.prefix else acc_prefix
                next_guards = _dedupe(edge.guards + acc_guards) if edge.guards else acc_guards
                if not edge.source_fn_name or edge.source_param_index < 0:
                    _record(next_prefix, next_guards)
                    continue
                next_cur = (
                    edge.pkg_dir,
                    edge.source_fn_kind,
                    edge.source_fn_name,
                    edge.source_param_index,
                )
                if next_cur in path_seen:
                    _record(next_prefix, next_guards)
                    continue
                _dfs(
                    next_cur,
                    next_prefix,
                    next_guards,
                    depth + 1,
                    path_seen | {next_cur},
                )

        start = (pkg_dir, fn_kind, fn_name, param_index)
        _dfs(start, "", [], 0, frozenset({start}))
        return results

    expanded: list[_RawRoute] = []
    seen_route_keys: set[tuple[str, str, str, int, tuple[str, ...]]] = set()
    for r in routes:
        if not r.go_enclosing_fn or r.go_param_index < 0:
            expanded.append(r)
            continue
        variants = _resolve_chains(r.go_pkg_dir, r.go_fn_kind, r.go_enclosing_fn, r.go_param_index)
        if not variants:
            expanded.append(r)
            continue
        for inc_prefix, inc_guards in variants:
            full_path = _join_paths(inc_prefix, r.path) if (inc_prefix and not r.is_dynamic) else r.path
            merged_guards = _dedupe(inc_guards + r.inherited_guards)
            rkey = (full_path, r.method, r.file_path, r.line, tuple(sorted(merged_guards)))
            if rkey in seen_route_keys:
                continue
            seen_route_keys.add(rkey)
            expanded.append(
                replace(
                    r,
                    path=full_path,
                    direct_guards=list(r.direct_guards),
                    inherited_guards=merged_guards,
                    public_markers=list(r.public_markers),
                )
            )
    routes[:] = expanded


# ---------------------------------------------------------------------------
# Java extractor (tree-sitter: Spring)
# ---------------------------------------------------------------------------


def _java_annotations(node: Any) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    if node is None:
        return out
    for child in node.named_children:
        if child.type == "modifiers":
            for mod in child.named_children:
                if mod.type in {"marker_annotation", "annotation"}:
                    name_n = mod.child_by_field_name("name")
                    name = _node_text(name_n).split(".")[-1] if name_n is not None else ""
                    args_n = mod.child_by_field_name("arguments")
                    args_txt = _node_text(args_n) if args_n is not None else ""
                    out.append((name, args_txt, _node_line(mod)))
    return out


def _java_mapping_paths(args_txt: str) -> list[str]:
    if not args_txt:
        return [""]
    m_named = re.search(r'(?:value|path)\s*=\s*(?:\{([^}]+)\}|"([^"]*)")', args_txt)
    if m_named:
        if m_named.group(2) is not None:
            return [m_named.group(2)]
        vals = re.findall(r'"([^"]*)"', m_named.group(1) or "")
        return vals or [""]
    stripped = args_txt.strip().strip("()").strip()
    if stripped.startswith("{"):
        vals = re.findall(r'"([^"]*)"', stripped)
        return vals or [""]
    m_pos = re.match(r'^"([^"]*)"$', stripped)
    if m_pos:
        return [m_pos.group(1)]
    # Fallback: first string literal if not exclusively a method/produces attribute
    m_any = re.search(r'^"([^"]*)"', stripped)
    if m_any:
        return [m_any.group(1)]
    return [""]


def _java_mapping_methods(ann_name: str, args_txt: str) -> list[str]:
    if ann_name in _JAVA_METHOD_MAP:
        return [_JAVA_METHOD_MAP[ann_name]]
    found = re.findall(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)", args_txt)
    return found if found else ["ANY"]


def _java_classify_auth_annotation(name: str, args_txt: str) -> tuple[list[str], list[str]]:
    if name in {"PermitAll", "Public", "AnonymousAllowed"}:
        return [], [f"@{name}"]
    if name == "PreAuthorize":
        low = args_txt.lower()
        if "permitall" in low:
            return [], [f"@PreAuthorize{args_txt[:40]}"]
        return [f"@PreAuthorize{args_txt[:60]}"], []
    if name in {"Secured", "RolesAllowed", "PostAuthorize"}:
        return [f"@{name}{args_txt[:60]}"], []
    return [], []


def _extract_java_routes(rel_path: str, text: str) -> list[_RawRoute]:
    parser = _get_ts_parser("java")
    if parser is None:
        return []
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    comments = _ts_collect_comments(root)
    routes: list[_RawRoute] = []

    for cls in _walk_ts(root):
        if cls.type != "class_declaration":
            continue
        cls_anns = _java_annotations(cls)
        cls_base_paths = [""]
        cls_guards: list[str] = []
        cls_pub: list[str] = []
        for name, args_txt, _ in cls_anns:
            if name == "RequestMapping":
                cls_base_paths = _java_mapping_paths(args_txt)
            else:
                g, p = _java_classify_auth_annotation(name, args_txt)
                cls_guards.extend(g)
                cls_pub.extend(p)

        body = cls.child_by_field_name("body")
        if body is None:
            continue
        for member in body.named_children:
            if member.type != "method_declaration":
                continue
            m_anns = _java_annotations(member)
            m_name_n = member.child_by_field_name("name")
            m_name = _node_text(m_name_n) if m_name_n is not None else "<method>"
            params_n = member.child_by_field_name("parameters")
            params_txt = _node_text(params_n) if params_n is not None else ""
            has_val = "@Valid" in params_txt or "@Validated" in params_txt

            m_guards: list[str] = []
            m_pub = list(cls_pub)
            mappings: list[tuple[str, str, int]] = []
            for name, args_txt, aline in m_anns:
                if name in _JAVA_METHOD_MAP or name == "RequestMapping":
                    for method in _java_mapping_methods(name, args_txt):
                        for sub in _java_mapping_paths(args_txt):
                            mappings.append((method, sub, aline))
                else:
                    g, p = _java_classify_auth_annotation(name, args_txt)
                    m_guards.extend(g)
                    m_pub.extend(p)
            if not mappings:
                continue
            for method, sub, aline in mappings:
                pub = list(m_pub)
                if _ts_has_public_comment(comments, aline, _node_line(member)):
                    pub.append("comment:public")
                for base_p in cls_base_paths:
                    routes.append(
                        _RawRoute(
                            method=method,
                            path=_join_paths(base_p, sub),
                            file_path=rel_path,
                            line=aline,
                            handler=m_name,
                            framework="spring",
                            direct_guards=m_guards,
                            inherited_guards=list(cls_guards),
                            public_markers=pub,
                            has_input_validation=has_val,
                        )
                    )
    return routes


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _collect_source_files(project_root: Path, max_files: int) -> list[tuple[str, Path]]:
    root = project_root.resolve()
    if not root.is_dir():
        return []
    collected: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if len(collected) >= max_files:
                return collected
            if _is_test_file(fname):
                continue
            suffix = PurePosixPath(fname).suffix.lower()
            if suffix not in _SOURCE_SUFFIXES:
                continue
            full = Path(dirpath) / fname
            try:
                if full.is_symlink():
                    resolved = full.resolve()
                    if not resolved.is_relative_to(root) or not resolved.is_file():
                        continue
                    size = resolved.stat().st_size
                else:
                    st = full.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    size = st.st_size
                if size > _MAX_SOURCE_FILE_BYTES:
                    continue
                rel = full.relative_to(root).as_posix()
            except OSError:
                continue
            collected.append((rel, full))
    return collected


def extract_route_matrix(project_root: Path, *, max_files: int = 500) -> dict[str, Any]:
    """Scan ``project_root`` deterministically and return the Route x Authz matrix."""
    if not project_root or max_files <= 0:
        return empty_route_matrix()
    files = _collect_source_files(project_root, max_files)
    modern_protocols = model_modern_protocols(project_root, max_files=max_files)
    if not files:
        empty = empty_route_matrix()
        empty["modern_protocols"] = modern_protocols
        return empty

    py_files = {rel for rel, _ in files if rel.endswith(".py")}
    raw_routes: list[_RawRoute] = []
    py_routers: dict[tuple[str, str], _PyRouterDef] = {}
    py_edges: list[_PyIncludeEdge] = []
    go_edges: list[_GoGroupMountEdge] = []

    for rel, full in files:
        try:
            text = full.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        suffix = PurePosixPath(rel).suffix.lower()
        if suffix == ".py":
            f_routes, f_routers, f_edges = _extract_python_routes(rel, text, py_files)
            raw_routes.extend(f_routes)
            py_routers.update(f_routers)
            py_edges.extend(f_edges)
        elif suffix == ".tsx":
            raw_routes.extend(_extract_js_ts_routes(rel, text, "tsx"))
        elif suffix == ".ts":
            raw_routes.extend(_extract_js_ts_routes(rel, text, "typescript"))
        elif suffix in {".js", ".jsx", ".mjs", ".cjs"}:
            raw_routes.extend(_extract_js_ts_routes(rel, text, "javascript"))
        elif suffix == ".go":
            g_routes, g_edges = _extract_go_routes(rel, text)
            raw_routes.extend(g_routes)
            go_edges.extend(g_edges)
        elif suffix == ".java":
            raw_routes.extend(_extract_java_routes(rel, text))

    _apply_py_include_edges(raw_routes, py_routers, py_edges)
    _apply_go_group_mounts(raw_routes, go_edges)
    routes = _finalize_routes(raw_routes)
    frameworks = sorted({str(r["framework"]) for r in routes})
    summary = {
        "total_routes": len(routes),
        "explicit_authz": sum(1 for r in routes if r["guard_status"] == "explicit_authz"),
        "authenticated_only": sum(1 for r in routes if r["guard_status"] == "authenticated_only"),
        "public_declared": sum(1 for r in routes if r["guard_status"] == "public_declared"),
        "missing_guard": sum(1 for r in routes if r["guard_status"] == "missing_guard"),
        "router_inherited": sum(1 for r in routes if r["guard_status"] == "router_inherited"),
        "unknown": sum(1 for r in routes if r["guard_status"] == "unknown"),
        "anomalies": sum(1 for r in routes if r["anomaly"]),
    }
    return {
        "files_scanned": len(files),
        "frameworks": frameworks,
        "routes": routes,
        "summary": summary,
        "modern_protocols": modern_protocols,
    }


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path, max_total_bytes: int) -> None:
    entries = zf.infolist()
    if len(entries) > _MAX_ZIP_ENTRIES:
        raise ValueError("ZIP contains too many entries")
    stage = dest.resolve()
    seen: set[str] = set()
    validated: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
    for entry in entries:
        raw_name = entry.filename.replace("\\", "/")
        path = PurePosixPath(raw_name)
        if (
            not path.parts
            or path.is_absolute()
            or ".." in path.parts
            or ":" in raw_name
            or "\x00" in raw_name
        ):
            raise ValueError("ZIP contains an unsafe path")
        mode = entry.external_attr >> 16
        if stat.S_ISLNK(mode) or (
            stat.S_IFMT(mode) and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))
        ):
            raise ValueError("ZIP symlinks and special files are not allowed")
        if entry.flag_bits & 1:
            raise ValueError("Encrypted ZIP files are not supported")
        canonical = str(path).casefold()
        if canonical in seen:
            raise ValueError("ZIP contains duplicate paths")
        seen.add(canonical)
        validated.append((entry, path))

    total_bytes = 0
    for entry, path in validated:
        if path.parts[0] == "__MACOSX":
            continue
        target = stage.joinpath(*path.parts)
        if not target.resolve().is_relative_to(stage):
            raise ValueError("ZIP path escapes extraction root")
        if entry.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(entry, "r") as src, target.open("xb") as dst:
            while chunk := src.read(64 * 1024):
                total_bytes += len(chunk)
                if total_bytes > max_total_bytes:
                    raise ValueError("ZIP exceeds maximum extracted byte limit")
                dst.write(chunk)


def extract_route_matrix_from_zip(
    archive_obj: zipfile.ZipFile | IO[bytes] | str | Path,
    *,
    max_files: int = 500,
    max_total_bytes: int = _DEFAULT_MAX_ZIP_BYTES,
) -> dict[str, Any]:
    """Safely extract ``archive_obj`` into a temp directory and return its route matrix."""
    with tempfile.TemporaryDirectory(prefix="shadowlens-route-matrix-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        if isinstance(archive_obj, zipfile.ZipFile):
            _safe_extract_zip(archive_obj, tmp_root, max_total_bytes)
        else:
            if hasattr(archive_obj, "seek"):
                archive_obj.seek(0)
            with zipfile.ZipFile(archive_obj, "r") as zf:
                _safe_extract_zip(zf, tmp_root, max_total_bytes)
        return extract_route_matrix(tmp_root, max_files=max_files)
