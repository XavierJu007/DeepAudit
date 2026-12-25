"""Deterministic Business Logic, IDOR, and Sibling Missing-Authz differential analyzer.

Performs zero-LLM static differential analysis over Route x Authz Matrix routes and
safely inspected local handler source snippets under ``root``:
1. ``sibling_missing_authz``: peer-controller auth/authz ratio differential.
2. ``horizontal_idor_candidate``: object-ID route/query parameter without ownership/tenant check.
3. ``workflow_guard_missing``: sensitive state-transition action lacking role/permission or state guard.
"""

from __future__ import annotations

import re
import stat
from collections import defaultdict
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_HANDLER_LINES = 120
_PROTECTED_GUARD_STATUSES = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1}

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
        "captcha",
        "captchaimage",
        "metrics",
        "docs",
        "redoc",
        "openapi.json",
        "openapi.yaml",
        "swagger",
        "swagger-ui",
        "favicon.ico",
        "robots.txt",
        ".well-known",
        "public",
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

_SENSITIVE_READ_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|private|manage|users?|accounts?|profiles?|orders?|invoices?|"
    r"payments?|billing|roles?|permissions?|settings?|config|configs?|secrets?|keys?|tokens?|"
    r"exports?|reports?|audit|logs?|tenants?|orgs?|organizations?|customers?|members?|records?|"
    r"wallets?|transfers?|withdrawals?|documents?|files?|projects?|tasks?)(?:/|$)",
    re.I,
)
_PRIVILEGED_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|roles?|permissions?|secrets?|keys?|config|billing|payments?|"
    r"withdraw|transfer|refund|grant)(?:/|$)",
    re.I,
)

# Path parameter forms: {id}, {userId}, <int:order_id>, :accountId, [id]
_PATH_PARAM_RE = re.compile(
    r"(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}|"
    r"<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>|"
    r"(?:^|/)(?::([A-Za-z_][A-Za-z0-9_]*))|"
    r"\[([A-Za-z_][A-Za-z0-9_]*)\])"
)
_OBJECT_ID_NAME_RE = re.compile(
    r"^(?:id|uid|oid|pid|uuid|guid|pk|"
    r"(?:user|order|account|customer|member|profile|invoice|payment|bill|doc|document|"
    r"file|record|item|ticket|project|task|report|wallet|card|tx|transaction|note|"
    r"message|comment|post|resource|entity|object|target|owner|org|tenant|team|group|"
    r"sub|subscription|session|key|secret|job|run|workflow|request|application)"
    r"(?:_?(?:id|uid|uuid|no|num|number|key|pk))?|"
    r"[a-z][a-z0-9_]*(?:_id|Id|ID|_uid|Uid|_uuid|Uuid|_pk|Pk))$",
    re.I,
)
_QUERY_ID_RE = re.compile(
    r"""(?:\.(?:args|query|query_params|GET)\s*(?:\.\s*get\s*\(\s*|\[\s*)["']([A-Za-z_][A-Za-z0-9_]*)["']"""
    r"""|\.(?:Query|DefaultQuery|QueryParam)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']"""
    r"""|@(?:RequestParam|QueryParam|Query)\s*\([^)]*["']([A-Za-z_][A-Za-z0-9_]*)["']"""
    r"""|\breq\.query\.([A-Za-z_][A-Za-z0-9_]*)"""
    r"""|\b([a-z][a-z0-9_]*(?:_id|Id|ID)|user_id|order_id|account_id|invoice_id|record_id)\s*:\s*(?:int|str|UUID|Optional|Query))""",
)

# Inline authentication / authorization signals inside a handler body or attached decorators.
_INLINE_AUTH_GUARD_RE = re.compile(
    r"\b(?:get_current_user|get_current_active_user|get_current_admin_user|current_user|"
    r"require_auth|require_login|require_user|require_role|require_roles|require_permission|"
    r"require_permissions|require_admin|require_superuser|require_project_permission|"
    r"login_required|permission_required|roles_required|verify_token|verify_jwt|"
    r"is_authenticated|check_auth|check_permission|check_role|ensure_authenticated|"
    r"AuthUtil|SecurityUtils|SecurityContextHolder|PreAuthorize|PostAuthorize|"
    r"RolesAllowed|Secured|UseGuards|AuthGuard|RolesGuard|Gate::authorize|"
    r"has_role|hasRole|has_permission|hasPermission|hasAuthority|hasAnyAuthority|"
    r"StatusUnauthorized|StatusForbidden)\b"
    r"|HTTPException\s*\([^)]*(?:401|403)"
    r"|status_code\s*=\s*(?:401|403)"
    r"|\.status\s*\(\s*(?:401|403)\s*\)",
    re.I,
)

# Ownership / tenant check signals in handler body.
_OWNERSHIP_CHECK_RE = re.compile(
    r"\b(?:current_user|currentUser|getLoginUser|getUserId|get_user_id|getCurrentUser|"
    r"owner|owner_id|ownerId|tenant|tenant_id|tenantId|principal|subject|AuthUtil|"
    r"SecurityUtils|SecurityContext|SecurityContextHolder|belongs_to|belongsTo|"
    r"is_owner|isOwner|check_owner|checkOwner|verify_owner|verifyOwner|assert_owner|"
    r"assertOwner|require_owner|requireOwner|check_tenant|checkTenant|require_tenant|"
    r"requireTenant|authorize_resource|can_access|canAccess|has_access|hasAccess|"
    r"created_by|createdBy|account_owner|resource_owner)\b"
    r"|\b(?:user_id|userId|owner_id|ownerId|account_id|accountId|tenant_id|tenantId|"
    r"org_id|orgId|member_id|memberId)\s*(?:==|!=|===|!==|\.equals\s*\()"
    r"|\b(?:req|request|ctx|session)\.user\b"
    r"|\bc\.Get\s*\(\s*[\"'](?:user|user_id|userId|uid|tenant|tenant_id|principal)[\"']",
    re.I,
)

# Explicit admin / ownership / resource-scoped dependency or annotation in signature/guards.
_STRONG_SCOPE_GUARD_RE = re.compile(
    r"(?:require_owner|check_owner|verify_owner|require_tenant|check_tenant|"
    r"require_project_permission|require_admin|get_current_admin|get_admin_user|"
    r"current_admin|is_admin|is_superuser|require_superuser|admin_only|AdminOnly|"
    r"IsAdminUser|hasRole\s*\([^)]*ADMIN|hasAuthority\s*\([^)]*admin|"
    r"principal\.id|authentication\.name|checkOwner|checkPermission|hasPermission)",
    re.I,
)

# Explicit role / permission guard inside handler or attached decorators.
_ROLE_PERM_GUARD_RE = re.compile(
    r"\b(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|RolesGuard|PermissionsGuard|"
    r"require_role|require_roles|require_permission|require_permissions|require_admin|"
    r"require_superuser|require_project_permission|permission_required|roles_required|"
    r"has_role|hasRole|hasAnyRole|has_permission|hasPermission|has_authority|hasAuthority|"
    r"hasAnyAuthority|check_role|checkRole|check_permission|checkPermission|checkPermi|"
    r"AuthUtil\.checkRole|AuthUtil\.checkPermi|is_admin|isAdmin|is_superuser|isSuperuser|"
    r"admin_only|AdminOnly|IsAdminUser|RoleMiddleware|authorize|enforce_policy)\b"
    r"|\.(?:role|roles|permissions|authorities)\s*(?:==|!=|===|!==|\bin\b|\.includes\s*\(|\.contains\s*\()",
    re.I,
)

# Workflow state-machine / precondition check guard (excluding bare status assignments).
_WORKFLOW_STATE_CHECK_RE = re.compile(
    r"\b(?:status|state|stage|phase)\s*(?:==|!=|===|!==|\bnot\s+in\b|\bin\b)"
    r"|\b(?:getStatus|getState)\s*\(\s*\)\s*(?:==|!=|\.equals\s*\()"
    r"|\.(?:status|state)\s*\.equals\s*\("
    r"|\.equals\s*\([^)]*(?:status|state|getStatus|getState)"
    r"|\bif\b[^\n]*(?:\.(?:status|state|is_approved|isApproved|is_paid|isPaid|is_refunded|"
    r"isRefunded|is_locked|isLocked|is_disabled|isDisabled|balance)\b|"
    r"\b(?:already_approved|already_paid|already_refunded|insufficient|can_transition|"
    r"allowed_transitions|valid_states)\b|\b(?:amount|balance)\s*[<>]=?)"
    r"|\b(?:assert|require|check)\b[^\n]*(?:status|state|balance|transition)"
    r"|\b(?:can_transition|validate_state|validateState|check_state|checkState|"
    r"check_status|checkStatus|verify_state|verifyState|transition_to|transitionTo|"
    r"allowed_transitions|with_for_update|select_for_update|optimistic_lock|"
    r"idempotency_key|idempotencyKey)\b"
    r"|\bSELECT\b[^\n]*\bFOR\s+UPDATE\b",
    re.I,
)

_WORKFLOW_ACTIONS = frozenset(
    {
        "approve",
        "reject",
        "pay",
        "refund",
        "reset",
        "export",
        "delete",
        "disable",
        "grant",
        "role",
        "withdraw",
        "transfer",
    }
)
_HIGH_RISK_WORKFLOW_ACTIONS = frozenset(
    {"approve", "pay", "refund", "delete", "grant", "role", "withdraw", "transfer"}
)
_ROLE_MUTATION_VERBS = frozenset(
    {"grant", "assign", "set", "update", "change", "revoke", "add", "remove", "bind", "promote"}
)
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_DECORATOR_OR_COMMENT_RE = re.compile(r"^\s*(?:@|#|//|/\*|\*|\]|\s*$)")


def _safe_rel(raw: str | None, root: Path) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    root_posix = str(root).replace("\\", "/").rstrip("/")
    resolved_posix = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
    for prefix in (resolved_posix, root_posix):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _sanitize_text(value: Any, root: Path) -> str:
    text = str(value or "")
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in text:
            text = text.replace(candidate, "<repo>")
    return text


def _is_public_route(route: dict[str, Any]) -> bool:
    if str(route.get("guard_status") or "") == "public_declared":
        return True
    path = str(route.get("path") or "").strip().lower().rstrip("/")
    if not path or path == "/":
        return False
    segments = [seg for seg in path.split("/") if seg]
    if any(seg in _PUBLIC_SEGMENTS for seg in segments):
        return True
    return any(path.endswith(suffix) for suffix in _PUBLIC_SUFFIXES)


def _tokenize_identifier(text: str) -> list[str]:
    if not text:
        return []
    expanded = _CAMEL_SPLIT_RE.sub(" ", text)
    return [tok.lower() for tok in re.findall(r"[A-Za-z0-9]+", expanded) if tok]


def _read_lines_safe(
    root: Path,
    root_resolved: Path,
    rel_path: str,
    cache: dict[str, list[str] | None],
) -> list[str] | None:
    if rel_path in cache:
        return cache[rel_path]
    if not rel_path:
        cache[rel_path] = None
        return None
    target = root / rel_path
    try:
        resolved = target.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved):
            cache[rel_path] = None
            return None
        st = resolved.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SOURCE_BYTES:
            cache[rel_path] = None
            return None
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = None
    cache[rel_path] = lines
    return lines


def _collect_attached_pre_lines(lines: list[str], start_idx: int) -> list[str]:
    """Collect immediately attached decorator/annotation/comment lines above ``start_idx``."""
    collected: list[str] = []
    idx = start_idx - 1
    steps = 0
    while idx >= 0 and steps < 8:
        raw = lines[idx]
        if not _DECORATOR_OR_COMMENT_RE.match(raw):
            break
        collected.append(raw)
        idx -= 1
        steps += 1
    collected.reverse()
    return collected


def _find_python_handler_bounds(
    lines: list[str], line_no: int, handler: str
) -> tuple[int, int, int] | None:
    """Return (def_idx, body_start_idx, end_idx_exclusive) for Python handler."""
    n = len(lines)
    idx = max(0, min(line_no - 1, n - 1))
    def_idx: int | None = None
    for probe in range(idx, min(n, idx + 15)):
        stripped = lines[probe].lstrip()
        if stripped.startswith(("def ", "async def ")):
            def_idx = probe
            break
        if (
            probe > idx
            and stripped
            and not stripped.startswith(("@", "#"))
            and not stripped.endswith((",", "(", ")", "\\"))
        ):
            # Stop if we walked into non-decorator executable code without finding def.
            if stripped.startswith(("class ", "return ", "if ", "for ", "while ")):
                break
    if def_idx is None and handler and re.match(r"^[A-Za-z_]\w*$", handler):
        pat = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(handler)}\s*\(")
        for probe, text in enumerate(lines):
            if pat.match(text):
                def_idx = probe
                break
    if def_idx is None:
        return None

    def_indent = len(lines[def_idx]) - len(lines[def_idx].lstrip(" \t"))
    # Locate end of signature line (handling multi-line signatures).
    sig_end = def_idx
    paren_depth = 0
    for probe in range(def_idx, min(n, def_idx + 15)):
        text = lines[probe]
        paren_depth += text.count("(") - text.count(")")
        sig_end = probe
        code_part = text.split("#", 1)[0].rstrip()
        if paren_depth <= 0 and code_part.endswith(":"):
            break

    # Handle single-line def like `def foo(id): return db.get(id)`.
    body_start = sig_end + 1
    end_idx = body_start
    limit = min(n, body_start + _MAX_HANDLER_LINES)
    while end_idx < limit:
        raw = lines[end_idx]
        stripped = raw.strip()
        if not stripped:
            end_idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if indent <= def_indent:
            break
        end_idx += 1
    return def_idx, body_start, end_idx


def _scan_code_braces(line: str, in_block_comment: bool) -> tuple[list[tuple[int, str]], bool]:
    """Yield ``(col, '{' | '}')`` outside strings and comments, returning updated block-comment state."""
    braces: list[tuple[int, str]] = []
    i = 0
    n = len(line)
    in_str: str | None = None
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in {'"', "'", "`"}:
            in_str = ch
            i += 1
            continue
        if ch in {"{", "}"}:
            braces.append((i, ch))
        i += 1
    return braces, in_block_comment


def _is_handler_open_brace(line: str, col: int) -> bool:
    """Return True if ``line[col] == '{'`` opens a handler/method body rather than a literal/destructure."""
    before = line[:col].rstrip()
    if not before:
        return True
    if before.endswith(("(", ",", "=", ":", "[", "return", "?")):
        return False
    return True


def _find_brace_handler_bounds(
    lines: list[str], line_no: int, handler: str
) -> tuple[int, int, int, int] | None:
    """Return ``(sig_start_idx, open_brace_idx, open_brace_col, end_idx_exclusive)``."""
    n = len(lines)
    idx = max(0, min(line_no - 1, n - 1))

    def _locate_open_from(start_idx: int) -> tuple[int, int] | None:
        in_block = False
        ann_paren_depth = 0
        for probe in range(start_idx, min(n, start_idx + 15)):
            text = lines[probe]
            stripped = text.lstrip()
            if ann_paren_depth > 0:
                ann_paren_depth += text.count("(") - text.count(")")
                continue
            if stripped.startswith("@"):
                ann_paren_depth = text.count("(") - text.count(")")
                continue
            braces, in_block = _scan_code_braces(text, in_block)
            for col, ch in braces:
                if ch == "{" and _is_handler_open_brace(text, col):
                    return probe, col
        return None

    found = _locate_open_from(idx)
    if found is None and handler and re.match(r"^[A-Za-z_$][\w$]*$", handler):
        pat = re.compile(
            rf"(?:\bfunction\s+{re.escape(handler)}\b|\b{re.escape(handler)}\s*=\s*(?:async\s*)?\(|\bfunc\s+(?:\([^)]*\)\s*)?{re.escape(handler)}\s*\()"
        )
        for probe, text in enumerate(lines):
            if pat.search(text):
                idx = probe
                found = _locate_open_from(probe)
                break
    if found is None:
        return None

    open_idx, open_col = found
    depth = 0
    started = False
    in_block = False
    end_idx = open_idx + 1
    limit = min(n, open_idx + _MAX_HANDLER_LINES)
    for probe in range(open_idx, limit):
        text = lines[probe]
        braces, in_block = _scan_code_braces(text, in_block)
        for col, ch in braces:
            if probe == open_idx and col < open_col:
                continue
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth <= 0:
                    return idx, open_idx, open_col, probe + 1
        end_idx = probe + 1
    return idx, open_idx, open_col, end_idx


def _strip_comments_for_guard_check(text: str, suffix: str) -> str:
    """Strip single-line/block comments so TODO comments never masquerade as real checks."""
    if not text:
        return ""
    if suffix == ".py":
        cleaned_lines = [line.split("#", 1)[0] for line in text.splitlines()]
        return "\n".join(cleaned_lines)
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    cleaned_lines = [re.sub(r"//.*$", "", line) for line in no_block.splitlines()]
    return "\n".join(cleaned_lines)


def _extract_handler_context(
    lines: list[str],
    line_no: int,
    handler: str,
    rel_path: str,
    code_index: Any = None,
) -> tuple[str, str]:
    """Return ``(header_and_decorators, body_only)`` for the route handler."""
    n = len(lines)
    if n == 0:
        return "", ""
    clamped = max(1, min(line_no, n))
    suffix = PurePosixPath(rel_path).suffix.lower()

    # Check CodeIndex outline first when available and tight.
    sym_bounds: tuple[int, int] | None = None
    if code_index is not None and hasattr(code_index, "get_file_outline"):
        try:
            outline = code_index.get_file_outline(rel_path)
        except Exception:
            outline = ()
        candidates = []
        for sym in outline:
            if sym.kind in {"class", "interface", "struct", "module"}:
                continue
            if sym.line_start <= clamped <= sym.line_end or (
                clamped <= sym.line_start <= clamped + 10
            ):
                name_match = bool(handler and sym.name == handler)
                candidates.append((not name_match, abs(sym.line_start - clamped), sym))
        if candidates:
            candidates.sort(
                key=lambda item: (item[0], item[1], item[2].line_end - item[2].line_start)
            )
            chosen = candidates[0][2]
            sym_bounds = (
                max(0, chosen.line_start - 1),
                min(n, min(chosen.line_end, chosen.line_start + _MAX_HANDLER_LINES)),
            )

    if suffix == ".py":
        py_bounds = _find_python_handler_bounds(lines, clamped, handler)
        if py_bounds is not None:
            def_idx, body_start, end_idx = py_bounds
            if sym_bounds is not None and sym_bounds[0] == def_idx:
                end_idx = max(end_idx, sym_bounds[1])
            pre_lines = _collect_attached_pre_lines(lines, min(clamped - 1, def_idx))
            header_lines = pre_lines + lines[min(clamped - 1, def_idx) : body_start]
            body_lines = list(lines[body_start:end_idx])
            # Single-line def inline body after ':'
            if not body_lines and body_start > 0:
                sig_line = lines[body_start - 1]
                colon_pos = sig_line.rfind(":")
                if colon_pos != -1 and sig_line[colon_pos + 1 :].strip():
                    body_lines = [sig_line[colon_pos + 1 :]]
            return (
                _strip_comments_for_guard_check("\n".join(header_lines), suffix),
                _strip_comments_for_guard_check("\n".join(body_lines), suffix),
            )
    else:
        brace_bounds = _find_brace_handler_bounds(lines, clamped, handler)
        if brace_bounds is not None:
            sig_start, open_idx, open_col, end_idx = brace_bounds
            if sym_bounds is not None and abs(sym_bounds[0] - sig_start) <= 3:
                end_idx = max(end_idx, sym_bounds[1])
            pre_lines = _collect_attached_pre_lines(lines, min(clamped - 1, sig_start))
            header_lines = pre_lines + lines[min(clamped - 1, sig_start) : open_idx + 1]
            open_line = lines[open_idx]
            tail_on_open = open_line[open_col + 1 :] if open_col >= 0 else ""
            body_lines = ([tail_on_open] if tail_on_open.strip() else []) + lines[
                open_idx + 1 : end_idx
            ]
            return (
                _strip_comments_for_guard_check("\n".join(header_lines), suffix),
                _strip_comments_for_guard_check("\n".join(body_lines), suffix),
            )

    # Generic fallback window when language/syntax is unconventional.
    start_idx = clamped - 1
    pre_lines = _collect_attached_pre_lines(lines, start_idx)
    end_idx = min(n, start_idx + 25)
    header = _strip_comments_for_guard_check("\n".join(pre_lines + [lines[start_idx]]), suffix)
    body = _strip_comments_for_guard_check("\n".join(lines[start_idx + 1 : end_idx]), suffix)
    return header, body


def _extract_object_id_params(path: str, header: str, body: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        clean = name.strip()
        if not clean or clean.lower() in seen:
            return
        if _OBJECT_ID_NAME_RE.match(clean):
            seen.add(clean.lower())
            found.append(clean)

    for match in _PATH_PARAM_RE.finditer(path):
        raw = next((g for g in match.groups() if g), "")
        _add(raw)

    if not found:
        for match in _QUERY_ID_RE.finditer(f"{header}\n{body}"):
            raw = next((g for g in match.groups() if g), "")
            _add(raw)
    return found


def _matched_workflow_action(method: str, path: str, handler: str) -> str | None:
    path_tokens: list[str] = []
    for seg in path.split("/"):
        if not seg or seg.startswith(("{", ":", "<", "[")):
            continue
        path_tokens.extend(_tokenize_identifier(seg))
    handler_tokens = _tokenize_identifier(handler)
    all_tokens = path_tokens + handler_tokens
    token_set = set(all_tokens)

    # Prefer non-'role' explicit transition verbs first.
    for tok in all_tokens:
        if tok in _WORKFLOW_ACTIONS and tok != "role":
            return tok
    if "role" in token_set or "roles" in token_set:
        if method in _STATE_CHANGING_METHODS or bool(token_set & _ROLE_MUTATION_VERBS):
            return "role"
    return None


def analyze_business_logic_anomalies(
    root: Path,
    routes: list[dict[str, Any]],
    code_index: Any = None,
    *,
    max_anomalies: int = 40,
) -> list[dict[str, Any]]:
    """Deterministically detect Business Logic / IDOR / Sibling Missing-Authz anomalies."""
    if not routes or max_anomalies <= 0:
        return []

    root_path = Path(root)
    root_resolved = root_path.resolve(strict=False)
    file_cache: dict[str, list[str] | None] = {}

    # Normalize in-scope routes and group by controller/router file.
    normalized_routes: list[dict[str, Any]] = []
    by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for raw in routes:
        if not isinstance(raw, dict):
            continue
        rel = _safe_rel(raw.get("file_path"), root_path)
        if not rel:
            continue
        item = {
            "method": str(raw.get("method") or "ANY").upper(),
            "path": _sanitize_text(raw.get("path") or "/", root_path)[:180],
            "file_path": rel,
            "line": max(1, int(raw.get("line") or 1)),
            "handler": str(raw.get("handler") or ""),
            "guard_status": str(raw.get("guard_status") or "unknown"),
            "guards": [str(g) for g in (raw.get("guards") or ()) if g],
        }
        normalized_routes.append(item)
        by_file[rel].append(item)

    anomalies: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int, str, str]] = set()

    def _emit(
        *,
        kind: str,
        severity: str,
        route: dict[str, Any],
        peer_protected_ratio: float | None,
        evidence: str,
        cwe_id: str,
    ) -> None:
        key = (kind, route["file_path"], route["line"], route["method"], route["path"])
        if key in seen_keys:
            return
        seen_keys.add(key)
        anomalies.append(
            {
                "anomaly_id": "",
                "kind": kind,
                "severity": severity,
                "method": route["method"],
                "path": route["path"],
                "file_path": route["file_path"],
                "line": route["line"],
                "peer_protected_ratio": peer_protected_ratio,
                "evidence": _sanitize_text(evidence, root_path)[:280],
                "cwe_id": cwe_id,
            }
        )

    # Pre-extract handler context per route when source file is readable under root.
    route_contexts: dict[tuple[str, int, str, str], tuple[str, str] | None] = {}
    for route in normalized_routes:
        rkey = (route["file_path"], route["line"], route["method"], route["path"])
        lines = _read_lines_safe(root_path, root_resolved, route["file_path"], file_cache)
        if lines is None:
            route_contexts[rkey] = None
        else:
            route_contexts[rkey] = _extract_handler_context(
                lines, route["line"], route["handler"], route["file_path"], code_index
            )

    # 1. Sibling Missing Authz differential analysis (grouped by file_path).
    for rel_path, file_routes in by_file.items():
        total = len(file_routes)
        if total < 3:
            continue
        protected_count = sum(
            1 for r in file_routes if r["guard_status"] in _PROTECTED_GUARD_STATUSES
        )
        ratio = protected_count / total
        if ratio < 0.6:
            continue
        rounded_ratio = round(ratio, 3)

        for route in file_routes:
            if route["guard_status"] in _PROTECTED_GUARD_STATUSES or _is_public_route(route):
                continue
            rkey = (route["file_path"], route["line"], route["method"], route["path"])
            ctx = route_contexts.get(rkey)
            if ctx is not None:
                header_text, body_text = ctx
                if _INLINE_AUTH_GUARD_RE.search(f"{header_text}\n{body_text}"):
                    continue

            is_mutating = route["method"] in _STATE_CHANGING_METHODS
            is_sensitive_read = bool(
                _SENSITIVE_READ_PATH_RE.search(route["path"])
                or _PATH_PARAM_RE.search(route["path"])
            )
            if not is_mutating and not is_sensitive_read:
                continue

            severity = (
                "high" if is_mutating or _PRIVILEGED_PATH_RE.search(route["path"]) else "medium"
            )
            _emit(
                kind="sibling_missing_authz",
                severity=severity,
                route=route,
                peer_protected_ratio=rounded_ratio,
                evidence=(
                    f"{protected_count}/{total} sibling routes in {rel_path} enforce auth/authz "
                    f"({ratio:.0%}), but {route['method']} {route['path']} has "
                    f"guard_status={route['guard_status']} without detected authorization."
                ),
                cwe_id="CWE-862",
            )

    # 2. Horizontal IDOR candidate & 3. Workflow guard missing.
    for route in normalized_routes:
        if _is_public_route(route):
            continue
        rkey = (route["file_path"], route["line"], route["method"], route["path"])
        ctx = route_contexts.get(rkey)
        guard_blob = " ".join(route["guards"])

        # Detector 2: horizontal_idor_candidate (requires readable handler source to avoid noise).
        if ctx is not None:
            header_text, body_text = ctx
            id_params = _extract_object_id_params(route["path"], header_text, body_text)
            if id_params:
                has_strong_scope = bool(
                    _STRONG_SCOPE_GUARD_RE.search(guard_blob)
                    or _STRONG_SCOPE_GUARD_RE.search(header_text)
                )
                has_body_owner_check = bool(_OWNERSHIP_CHECK_RE.search(body_text))
                if not has_strong_scope and not has_body_owner_check:
                    is_high = (
                        route["method"] in _STATE_CHANGING_METHODS
                        or route["guard_status"] not in _PROTECTED_GUARD_STATUSES
                    )
                    params_label = ", ".join(id_params[:3])
                    _emit(
                        kind="horizontal_idor_candidate",
                        severity="high" if is_high else "medium",
                        route=route,
                        peer_protected_ratio=None,
                        evidence=(
                            f"Route {route['method']} {route['path']} accepts object-ID parameter(s) "
                            f"[{params_label}], but handler body at {route['file_path']}:{route['line']} "
                            "lacks detected ownership/tenant scoping checks."
                        ),
                        cwe_id="CWE-639",
                    )

        # Detector 3: workflow_guard_missing.
        action = _matched_workflow_action(route["method"], route["path"], route["handler"])
        if action:
            has_explicit_role = route["guard_status"] == "explicit_authz" or bool(
                _ROLE_PERM_GUARD_RE.search(guard_blob)
            )
            has_state_check = False
            if ctx is not None:
                header_text, body_text = ctx
                combined = f"{header_text}\n{body_text}"
                if _ROLE_PERM_GUARD_RE.search(combined):
                    has_explicit_role = True
                if _WORKFLOW_STATE_CHECK_RE.search(body_text):
                    has_state_check = True

            is_authenticated = route["guard_status"] in _PROTECTED_GUARD_STATUSES
            # Explicit role/perm guard OR (authenticated + workflow state-check guard) suppresses.
            is_guarded = has_explicit_role or (is_authenticated and has_state_check)
            if not is_guarded:
                is_high = action in _HIGH_RISK_WORKFLOW_ACTIONS or not is_authenticated
                _emit(
                    kind="workflow_guard_missing",
                    severity="high" if is_high else "medium",
                    route=route,
                    peer_protected_ratio=None,
                    evidence=(
                        f"Sensitive workflow action '{action}' on {route['method']} {route['path']} "
                        f"({route['file_path']}:{route['line']}, guard_status={route['guard_status']}) "
                        "lacks explicit role/permission or workflow state-check guard."
                    ),
                    cwe_id="CWE-841",
                )

    anomalies.sort(
        key=lambda item: (
            -_SEVERITY_RANK.get(item["severity"], 0),
            item["kind"],
            item["file_path"],
            item["line"],
            item["method"],
            item["path"],
        )
    )
    bounded = anomalies[:max_anomalies]
    for idx, item in enumerate(bounded, 1):
        item["anomaly_id"] = f"bla-{idx:03d}"
    return bounded


__all__ = ["analyze_business_logic_anomalies"]
