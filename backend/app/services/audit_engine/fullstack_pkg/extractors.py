"""Frontend API call, client-side guard, and DOM/execution/prototype sink extractors."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any

from .constants import (
    _CLIENT_METHOD_CALL_RE,
    _DOC_WRITE_RE,
    _EVAL_RE,
    _FETCH_CALL_RE,
    _HTTP_METHODS,
    _INNER_OUTER_HTML_RE,
    _IS_ADMIN_RE,
    _JSX_COMP_TAG_RE,
    _JSX_GUARD_RE,
    _JSX_GUARD_SELF_RE,
    _JSX_ROLE_PROP_RE,
    _META_ROLES_RE,
    _METHOD_PROP_RE,
    _NEW_FUNC_RE,
    _OBJ_REQUEST_CALL_RE,
    _ONMESSAGE_RE,
    _ORIGIN_CHECK_RE,
    _POSTMSG_LISTENER_RE,
    _PROTO_GUARD_LINE_RE,
    _PROTO_SINK_RE,
    _REACT_DANGER_RE,
    _ROLE_CALL_RE,
    _ROUTE_COMP_RE,
    _ROUTE_PATH_RE,
    _ROUTER_BEFORE_EACH_RE,
    _STATIC_STRING_ONLY_RE,
    _URL_PROP_RE,
    _USE_AUTH_RE,
    _VUE_DIRECTIVE_GUARD_RE,
    _VUE_VHTML_RE,
    _VUE_VIF_GUARD_RE,
)
from .source_scanner import (
    _dedupe,
    _line_no,
    _match_balanced,
    _sanitize_snippet,
    _scope_at,
    _split_top_level_args,
)
from .url_and_flow import (
    _extract_assigned_vars,
    _extract_object_prop_value,
    _extract_vars_from_expr,
    _is_expr_sanitized,
    _normalize_url_expr,
)


def _extract_api_calls(
    rel_path: str,
    script_text: str,
    scopes: list[tuple[str, str]],
    default_comp: str,
) -> list[dict[str, Any]]:
    stem = PurePosixPath(rel_path).stem
    calls: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    def _add(
        method: str, norm_path: str, raw_path: str, offset: int, call_end: int, client: str
    ) -> None:
        line = _line_no(script_text, offset)
        key = (method, norm_path, line)
        if key in seen:
            return
        seen.add(key)
        enc, enc_comp = _scope_at(scopes, line, default_comp, stem)
        calls.append(
            {
                "method": method,
                "path": norm_path,
                "raw_path": raw_path,
                "file_path": rel_path,
                "line_start": line,
                "enclosing": enc,
                "enclosing_component": enc_comp,
                "client": client,
                "assigned_vars": _extract_assigned_vars(script_text, offset, call_end),
            }
        )

    # 1. fetch(url, opts?)
    for m in _FETCH_CALL_RE.finditer(script_text):
        open_idx = m.end() - 1
        close_idx = _match_balanced(script_text, open_idx, "(", ")")
        args = _split_top_level_args(script_text[open_idx + 1 : close_idx - 1])
        if not args:
            continue
        parsed_url = _normalize_url_expr(args[0])
        if not parsed_url:
            continue
        method = "GET"
        if len(args) >= 2:
            mm = _METHOD_PROP_RE.search(args[1])
            if mm:
                method = mm.group(1).upper()
        _add(method, parsed_url[0], parsed_url[1], m.start(), close_idx, "fetch")

    # 2. axios.<method>(...) / api.<method>(...) / http.<method>(...) / request.<method>(...)
    for m in _CLIENT_METHOD_CALL_RE.finditer(script_text):
        client = m.group(1).lstrip("$").lower()
        verb = m.group(2).upper()
        open_idx = m.end() - 1
        close_idx = _match_balanced(script_text, open_idx, "(", ")")
        args = _split_top_level_args(script_text[open_idx + 1 : close_idx - 1])
        if not args:
            continue
        if verb == "REQUEST" or (args[0].lstrip().startswith("{") and _URL_PROP_RE.search(args[0])):
            url_m = _URL_PROP_RE.search(args[0])
            if not url_m:
                continue
            url_expr = _extract_object_prop_value(args[0], url_m.end())
            parsed_url = _normalize_url_expr(url_expr)
            if not parsed_url:
                continue
            mm = _METHOD_PROP_RE.search(args[0])
            method = mm.group(1).upper() if mm else "GET"
        else:
            parsed_url = _normalize_url_expr(args[0])
            if not parsed_url:
                continue
            method = verb if verb in _HTTP_METHODS else "GET"
        _add(method, parsed_url[0], parsed_url[1], m.start(), close_idx, client)

    # 3. request({ url: ..., method: ... }) / axios({ url: ..., method: ... })
    for m in _OBJ_REQUEST_CALL_RE.finditer(script_text):
        client = m.group(1).lstrip("$").lower()
        brace_idx = m.end() - 1
        brace_end = _match_balanced(script_text, brace_idx, "{", "}")
        obj_body = script_text[brace_idx + 1 : brace_end - 1]
        url_m = _URL_PROP_RE.search(obj_body)
        if not url_m:
            continue
        url_expr = _extract_object_prop_value(obj_body, url_m.end())
        parsed_url = _normalize_url_expr(url_expr)
        if not parsed_url:
            continue
        mm = _METHOD_PROP_RE.search(obj_body)
        method = mm.group(1).upper() if mm else "GET"
        call_end = script_text.find(")", brace_end)
        end_idx = call_end + 1 if call_end != -1 else brace_end
        _add(method, parsed_url[0], parsed_url[1], m.start(), end_idx, client)

    return calls


def _extract_client_guards(
    rel_path: str,
    template_text: str,
    script_text: str,
    combined_text: str,
    scopes: list[tuple[str, str]],
    default_comp: str,
    is_vue: bool,
) -> list[dict[str, Any]]:
    stem = PurePosixPath(rel_path).stem
    guards: list[dict[str, Any]] = []
    seen: set[tuple[int, str, str]] = set()
    covered_role_lines: set[int] = set()

    def _add(
        guard_type: str,
        authz_kind: str,
        label: str,
        offset: int,
        text_for_line: str,
        *,
        protected_components: list[str] | None = None,
        protected_routes: list[str] | None = None,
    ) -> None:
        line = _line_no(text_for_line, offset)
        key = (line, guard_type, label)
        if key in seen:
            return
        seen.add(key)
        enc, enc_comp = _scope_at(scopes, line, default_comp, stem)
        if is_vue and not enc_comp:
            enc_comp = default_comp
        guards.append(
            {
                "guard_type": guard_type,
                "authz_kind": authz_kind,
                "label": label[:120],
                "file_path": rel_path,
                "line_start": line,
                "enclosing": enc,
                "enclosing_component": enc_comp,
                "protected_components": _dedupe(protected_components or []),
                "protected_routes": _dedupe(protected_routes or []),
            }
        )

    # 1. React JSX <ProtectedRoute ...><Comp /></ProtectedRoute> & <RequireAuth ...>
    matched_jsx_spans: list[tuple[int, int]] = []
    for m in _JSX_GUARD_RE.finditer(script_text):
        matched_jsx_spans.append((m.start(), m.end()))
        tag, attrs, inner = m.group(1), m.group(2), m.group(3)
        comps = [
            c
            for c in _JSX_COMP_TAG_RE.findall(inner)
            if c not in {"ProtectedRoute", "RequireAuth", "Route"}
        ]
        if not comps:
            # Check element={<AdminPanel />} style prop on enclosing Route/self
            ctx = script_text[max(0, m.start() - 120) : m.end()]
            comps = [
                c
                for c in _JSX_COMP_TAG_RE.findall(ctx)
                if c not in {"ProtectedRoute", "RequireAuth", "Route", "Routes"}
            ]
        authz_kind = "role_guard" if _JSX_ROLE_PROP_RE.search(attrs) else "auth_guard"
        _add(tag, authz_kind, f"<{tag}>", m.start(), script_text, protected_components=comps)
    for m in _JSX_GUARD_SELF_RE.finditer(script_text):
        if any(s <= m.start() < e for s, e in matched_jsx_spans):
            continue
        tag, attrs = m.group(1), m.group(2)
        authz_kind = "role_guard" if _JSX_ROLE_PROP_RE.search(attrs) else "auth_guard"
        ctx = script_text[max(0, m.start() - 120) : m.end() + 120]
        comps = [
            c
            for c in _JSX_COMP_TAG_RE.findall(ctx)
            if c not in {"ProtectedRoute", "RequireAuth", "Route", "Routes"}
        ]
        _add(tag, authz_kind, f"<{tag}>", m.start(), script_text, protected_components=comps)

    # 2. Vue Router beforeEach
    for m in _ROUTER_BEFORE_EACH_RE.finditer(script_text):
        open_idx = m.end() - 1
        close_idx = _match_balanced(script_text, open_idx, "(", ")")
        body = script_text[open_idx:close_idx]
        authz_kind = (
            "role_guard"
            if re.search(r"\b(?:roles?|admin|permi|permission)\b", body, re.I)
            else "auth_guard"
        )
        routes = re.findall(r"""['"](/[A-Za-z0-9_/-]+)['"]""", body)
        _add(
            "router.beforeEach",
            authz_kind,
            "router.beforeEach",
            m.start(),
            script_text,
            protected_routes=routes,
        )

    # 3. Vue/React route meta: { roles: [...] }
    for m in _META_ROLES_RE.finditer(script_text):
        meta_body = m.group(1)
        is_role = bool(re.search(r"\b(?:roles?|permissions?|perms?|admin)\b", meta_body, re.I))
        ctx = script_text[max(0, m.start() - 240) : min(len(script_text), m.end() + 180)]
        comps = [g1 or g2 for g1, g2 in _ROUTE_COMP_RE.findall(ctx) if g1 or g2]
        routes = _ROUTE_PATH_RE.findall(ctx)
        label = "meta: { " + " ".join(meta_body.split())[:80] + " }"
        _add(
            "meta_roles",
            "role_guard" if is_role else "auth_guard",
            label,
            m.start(),
            script_text,
            protected_components=comps,
            protected_routes=routes,
        )

    # 4. Vue template v-if="hasRole(...)" and v-hasPermi / v-hasRole
    if is_vue:
        for m in _VUE_VIF_GUARD_RE.finditer(template_text):
            line = _line_no(template_text, m.start())
            covered_role_lines.add(line)
            _add(
                "v-if_guard", "role_guard", f'v-if="{m.group(1).strip()}"', m.start(), template_text
            )
        for m in _VUE_DIRECTIVE_GUARD_RE.finditer(template_text):
            directive = m.group(1)
            val = f'="{m.group(2).strip()}"' if m.group(2) else ""
            _add(directive, "role_guard", f"{directive}{val}", m.start(), template_text)

    # 5. hasRole(...) / hasPermission(...) / hasPermi(...) / checkRole(...)
    for m in _ROLE_CALL_RE.finditer(combined_text):
        line = _line_no(combined_text, m.start())
        if line in covered_role_lines:
            continue
        _add(
            m.group(1),
            "role_guard",
            f"{m.group(1)}({m.group(2).strip()})",
            m.start(),
            combined_text,
        )

    # 6. isAdmin
    for m in _IS_ADMIN_RE.finditer(combined_text):
        line = _line_no(combined_text, m.start())
        if line in covered_role_lines:
            continue
        _add("isAdmin", "role_guard", "isAdmin", m.start(), combined_text)

    # 7. useAuth / usePermission / useRole
    for m in _USE_AUTH_RE.finditer(script_text):
        hook = m.group(1)
        authz_kind = "role_guard" if hook in {"usePermission", "useRole"} else "auth_guard"
        _add(hook, authz_kind, f"{hook}()", m.start(), script_text)

    return guards


def _extract_handler_body(script_text: str, start_idx: int) -> str:
    """Extract inline arrow/function callback body or same-file named handler body."""
    tail = script_text[start_idx : start_idx + 240]
    brace_rel = tail.find("{")
    semi_rel = tail.find(";")
    newline_rel = tail.find("\n")

    # Inline callback containing `{ ... }`
    if brace_rel != -1 and (semi_rel == -1 or brace_rel < semi_rel):
        open_idx = start_idx + brace_rel
        close_idx = _match_balanced(script_text, open_idx, "{", "}")
        return script_text[open_idx:close_idx]

    # Single-expression arrow callback without braces
    if "=>" in tail and (newline_rel == -1 or tail.find("=>") < newline_rel):
        end_rel = semi_rel if semi_rel != -1 else (newline_rel if newline_rel != -1 else len(tail))
        return tail[:end_rel]

    # Named function reference: window.addEventListener('message', handleMsg)
    name_m = re.match(r"([A-Za-z_$][\w$]*)", tail.lstrip())
    if name_m:
        fname = re.escape(name_m.group(1))
        def_m = re.search(
            rf"\b(?:function\s+{fname}\s*\([^)]*\)\s*\{{|(?:const|let|var)\s+{fname}\s*=\s*(?:async\s*)?(?:function\s*\([^)]*\)|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)\s*\{{)",
            script_text,
        )
        if def_m:
            open_idx = def_m.end() - 1
            close_idx = _match_balanced(script_text, open_idx, "{", "}")
            return script_text[open_idx:close_idx]
        # Single-line arrow function definition
        arrow_m = re.search(
            rf"\b(?:const|let|var)\s+{fname}\s*=\s*[^\n;]+",
            script_text,
        )
        if arrow_m:
            return arrow_m.group(0)
    return tail


def _extract_dom_sinks(
    rel_path: str,
    repo_root: Path,
    template_text: str,
    script_text: str,
    scopes: list[tuple[str, str]],
    default_comp: str,
    sanitized_vars: dict[str, str],
    is_vue: bool,
) -> list[dict[str, Any]]:
    stem = PurePosixPath(rel_path).stem
    sinks: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def _add(
        sink_type: str,
        expr: str,
        offset: int,
        text_for_line: str,
        *,
        is_sanitized: bool = False,
        sanitizer: str | None = None,
        snippet: str | None = None,
    ) -> None:
        line = _line_no(text_for_line, offset)
        clean_expr = expr.strip()[:160]
        key = (sink_type, line, clean_expr)
        if key in seen:
            return
        seen.add(key)
        enc, enc_comp = _scope_at(scopes, line, default_comp, stem)
        if is_vue and not enc_comp:
            enc_comp = default_comp
        sinks.append(
            {
                "sink_type": sink_type,
                "file_path": rel_path,
                "line_start": line,
                "enclosing": enc,
                "enclosing_component": enc_comp,
                "expression": clean_expr,
                "referenced_vars": _extract_vars_from_expr(clean_expr),
                "is_static_literal": bool(_STATIC_STRING_ONLY_RE.match(clean_expr)),
                "is_sanitized": is_sanitized,
                "sanitizer": sanitizer,
                "snippet": _sanitize_snippet(snippet or clean_expr, repo_root),
            }
        )

    # 1. React dangerouslySetInnerHTML
    for m in _REACT_DANGER_RE.finditer(script_text):
        expr = m.group(1).strip()
        san = _is_expr_sanitized(expr, sanitized_vars)
        _add(
            "dangerouslySetInnerHTML",
            expr,
            m.start(),
            script_text,
            is_sanitized=bool(san),
            sanitizer=san,
            snippet=m.group(0),
        )

    # 2. Vue v-html
    if is_vue:
        for m in _VUE_VHTML_RE.finditer(template_text):
            expr = m.group(1).strip()
            san = _is_expr_sanitized(expr, sanitized_vars)
            _add(
                "v-html",
                expr,
                m.start(),
                template_text,
                is_sanitized=bool(san),
                sanitizer=san,
                snippet=m.group(0),
            )

    # 3. innerHTML / outerHTML assignments
    for m in _INNER_OUTER_HTML_RE.finditer(script_text):
        sink_type = m.group(1)
        expr = m.group(2).strip()
        san = _is_expr_sanitized(expr, sanitized_vars)
        _add(
            sink_type,
            expr,
            m.start(),
            script_text,
            is_sanitized=bool(san),
            sanitizer=san,
            snippet=m.group(0),
        )

    # 4. document.write / document.writeln
    for m in _DOC_WRITE_RE.finditer(script_text):
        expr = m.group(1).strip()
        san = _is_expr_sanitized(expr, sanitized_vars)
        _add(
            "document.write",
            expr,
            m.start(),
            script_text,
            is_sanitized=bool(san),
            sanitizer=san,
            snippet=m.group(0),
        )

    # 5. eval(
    for m in _EVAL_RE.finditer(script_text):
        close_idx = _match_balanced(script_text, m.end() - 1, "(", ")")
        expr = script_text[m.end() : close_idx - 1].strip()
        _add("eval", expr, m.start(), script_text, snippet=script_text[m.start() : close_idx])

    # 6. new Function(...)
    for m in _NEW_FUNC_RE.finditer(script_text):
        close_idx = _match_balanced(script_text, m.end() - 1, "(", ")")
        expr = script_text[m.end() : close_idx - 1].strip()
        _add(
            "new Function", expr, m.start(), script_text, snippet=script_text[m.start() : close_idx]
        )

    # 7. postMessage listener without event.origin verification
    for m in _POSTMSG_LISTENER_RE.finditer(script_text):
        body = _extract_handler_body(script_text, m.end())
        if _ORIGIN_CHECK_RE.search(body):
            continue
        _add(
            "postmessage_origin_missing",
            body[:120],
            m.start(),
            script_text,
            snippet=m.group(0) + body[:100],
        )

    for m in _ONMESSAGE_RE.finditer(script_text):
        body = _extract_handler_body(script_text, m.end())
        if _ORIGIN_CHECK_RE.search(body):
            continue
        _add(
            "postmessage_origin_missing",
            body[:120],
            m.start(),
            script_text,
            snippet=m.group(0) + body[:100],
        )

    # 8. Prototype pollution sinks (__proto__ / constructor.prototype)
    script_lines = script_text.splitlines()
    for line_idx, line in enumerate(script_lines):
        if not _PROTO_SINK_RE.search(line):
            continue
        # Skip pure denylist/guard checks (e.g. `if (k === '__proto__') return`)
        if _PROTO_GUARD_LINE_RE.search(line) and "=" not in re.sub(r"[=!<>]==?", "", line):
            continue
        offset = sum(len(script_lines[i]) + 1 for i in range(line_idx))
        _add("prototype_pollution_sink", line.strip(), offset, script_text, snippet=line.strip())

    return sinks
