"""Grounded HTTP endpoint and parameter extraction from route matrices and evidence chains."""

from __future__ import annotations

import re
from typing import Any

from ..blackboard.models import CandidateFinding
from .common import (
    _EXPLICIT_HTTP_VERB_PATH_RE,
    _GO_ROUTE_RE,
    _JAXRS_METHOD_RE,
    _JAXRS_PATH_RE,
    _JS_ROUTE_RE,
    _JSON_BODY_HINT_RE,
    _NEST_CTRL_RE,
    _NEST_METHOD_RE,
    _PARAM_PATTERNS,
    _PHP_LARAVEL_RE,
    _PHP_SYMFONY_RE,
    _PY_DECORATOR_RE,
    _PY_ROUTE_RE,
    _RUBY_ROUTE_RE,
    _SPRING_METHOD_ANN_RE,
    _SPRING_METHOD_MAP,
    _SPRING_REQ_MAP_RE,
    _SPRING_REQ_METHOD_RE,
    _WEB_SERVLET_RE,
    _extract_spring_path,
    _GroundedEndpoint,
    _is_non_http_lifecycle_finding,
    _join_route_paths,
    _looks_like_fs_path,
    _norm_path,
    _symbol_matches,
)


def _extract_params_and_body_hint(finding: CandidateFinding) -> tuple[tuple[str, ...], bool]:
    params: list[str] = []
    seen: set[str] = set()
    snippets = [step.code_snippet for step in finding.evidence_chain if step.code_snippet]
    if finding.code_context:
        snippets.append(finding.code_context)
    combined = "\n".join(snippets)
    for pattern in _PARAM_PATTERNS:
        for match in pattern.finditer(combined):
            name = (match.group(1) or "").strip()
            if name and name not in seen:
                seen.add(name)
                params.append(name)
    prefer_json = bool(_JSON_BODY_HINT_RE.search(combined))
    return tuple(params[:4]), prefer_json


def _normalize_route_matrix_item(item: dict[str, Any]) -> dict[str, Any] | None:
    file_path = _norm_path(item.get("file_path"))
    if not file_path:
        return None
    method = str(item.get("method") or "").strip().upper()
    path = str(item.get("path") or "").strip()
    handler = str(item.get("handler") or "").strip()
    line = int(item.get("line") or 0)

    # Also accept recon_model["entrypoints"] route dicts: {"kind": "route", "symbol": "POST /path", ...}
    if (not method or not path) and item.get("kind") == "route":
        sym = str(item.get("symbol") or "").strip()
        match = re.match(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|ANY)\s+(/\S*)$", sym, re.I)
        if match:
            method = match.group(1).upper()
            path = match.group(2)

    if not path or not path.startswith("/") or _looks_like_fs_path(path):
        return None
    if method not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ANY"}:
        return None
    return {
        "method": method,
        "path": path,
        "file_path": file_path,
        "line": line,
        "handler": handler,
        "framework": str(item.get("framework") or "").strip(),
        "guard_status": str(item.get("guard_status") or "").strip(),
        "guards": list(item.get("guards") or ()) if isinstance(item.get("guards"), list) else [],
    }


def _match_route_matrix(
    finding: CandidateFinding,
    route_matrix: list[dict[str, Any]] | None,
    params: tuple[str, ...],
    prefer_json: bool,
) -> _GroundedEndpoint | None:
    if not route_matrix or _is_non_http_lifecycle_finding(finding):
        return None

    normalized_routes = [
        norm
        for raw in route_matrix
        if isinstance(raw, dict) and (norm := _normalize_route_matrix_item(raw))
    ]
    if not normalized_routes:
        return None

    routes_by_file: dict[str, list[dict[str, Any]]] = {}
    for route in normalized_routes:
        routes_by_file.setdefault(route["file_path"], []).append(route)

    anchors: list[tuple[int, str, str | None, int]] = []
    for step in finding.evidence_chain:
        priority = 0 if step.role == "source" else 2
        f_path = _norm_path(step.file_path)
        if f_path:
            anchors.append((priority, f_path, step.symbol, int(step.line_start or 0)))
    if finding.file_path:
        anchors.append(
            (1, _norm_path(finding.file_path), finding.symbol_name, int(finding.line_start or 0))
        )

    best: tuple[int, int, dict[str, Any]] | None = None

    for anchor_prio, f_path, symbol, line_start in anchors:
        candidates = routes_by_file.get(f_path)
        if not candidates:
            continue
        for route in candidates:
            sym_match = _symbol_matches(route["handler"], symbol)
            r_line = route["line"]
            distance = abs(r_line - line_start) if (r_line and line_start) else 9999
            if sym_match:
                score = anchor_prio * 10
            elif r_line and line_start and distance <= 20:
                score = anchor_prio * 10 + 3
            elif len(candidates) == 1 and anchor_prio <= 1:
                score = anchor_prio * 10 + 6
            else:
                continue
            cand_key = (score, distance, route)
            if best is None or cand_key[:2] < best[:2]:
                best = cand_key

    if best is None:
        return None
    chosen = best[2]
    method = chosen["method"]
    if method == "ANY":
        method = "POST" if (prefer_json or params) else "GET"
    ref = f"{chosen['file_path']}:{chosen['line']}" if chosen["line"] else chosen["file_path"]
    return _GroundedEndpoint(
        method=method,
        path=chosen["path"],
        params=params,
        prefer_json=prefer_json,
        source_ref=ref,
        route_entry=chosen,
    )


def _extract_endpoint_from_evidence(
    finding: CandidateFinding,
    params: tuple[str, ...],
    prefer_json: bool,
) -> _GroundedEndpoint | None:
    if not finding.evidence_chain or _is_non_http_lifecycle_finding(finding):
        return None

    ordered_steps = sorted(
        finding.evidence_chain,
        key=lambda s: (0 if s.role == "source" else 1, s.step),
    )

    # Track optional class-level prefixes per file (e.g. Spring @RequestMapping or NestJS @Controller).
    class_prefix_by_file: dict[str, str] = {}
    for step in ordered_steps:
        snippet = step.code_snippet or ""
        f_path = _norm_path(step.file_path)
        if not snippet or not f_path:
            continue
        req_match = _SPRING_REQ_MAP_RE.search(snippet)
        if req_match and not _SPRING_METHOD_ANN_RE.search(snippet):
            # Treat as class prefix if snippet contains class declaration or no RequestMethod
            if "class " in snippet or not _SPRING_REQ_METHOD_RE.search(
                req_match.group("args") or ""
            ):
                prefix = _extract_spring_path(req_match.group("args"))
                if prefix and f_path not in class_prefix_by_file:
                    class_prefix_by_file[f_path] = prefix
        nest_ctrl = _NEST_CTRL_RE.search(snippet)
        if nest_ctrl and f_path not in class_prefix_by_file:
            class_prefix_by_file[f_path] = nest_ctrl.group(1).strip()

    for step in ordered_steps:
        snippet = step.code_snippet or ""
        f_path = _norm_path(step.file_path)
        ref = f"{f_path}:{step.line_start}" if f_path else None
        prefix = class_prefix_by_file.get(f_path, "")

        # 1. Spring @GetMapping / @PostMapping / @PutMapping / @DeleteMapping / @PatchMapping
        m_spring = _SPRING_METHOD_ANN_RE.search(snippet)
        if m_spring:
            method = _SPRING_METHOD_MAP[m_spring.group("ann")]
            sub = _extract_spring_path(m_spring.group("args"))
            # Also check inline @RequestMapping in the same snippet if class prefix not captured yet
            inline_prefix = prefix
            if not inline_prefix:
                req_in_snip = _SPRING_REQ_MAP_RE.search(snippet)
                if req_in_snip:
                    inline_prefix = _extract_spring_path(req_in_snip.group("args"))
            full_path = _join_route_paths(inline_prefix, sub)
            if full_path != "/" or sub or inline_prefix:
                return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        # 2. Spring @RequestMapping with path (method-level or combined)
        m_req = _SPRING_REQ_MAP_RE.search(snippet)
        if m_req and "class " not in snippet:
            args_txt = m_req.group("args") or ""
            sub = _extract_spring_path(args_txt)
            m_verb = _SPRING_REQ_METHOD_RE.search(args_txt)
            method = m_verb.group(1) if m_verb else ("POST" if prefer_json else "GET")
            base = "" if (prefix and sub == prefix) else prefix
            full_path = _join_route_paths(base, sub)
            if sub or base:
                return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        # 3. JAX-RS @Path + @GET/@POST/...
        m_jax = _JAXRS_PATH_RE.search(snippet)
        if m_jax:
            m_verb = _JAXRS_METHOD_RE.search(snippet)
            method = m_verb.group(1) if m_verb else ("POST" if prefer_json else "GET")
            full_path = _join_route_paths(prefix, m_jax.group(1))
            return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        # 4. Java Servlet @WebServlet
        m_serv = _WEB_SERVLET_RE.search(snippet)
        if m_serv:
            method = "POST" if ("doPost" in snippet or prefer_json) else "GET"
            full_path = _join_route_paths("", m_serv.group(1))
            return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        # 5. Python FastAPI / Flask / Blueprint decorators
        m_py = _PY_DECORATOR_RE.search(snippet)
        if m_py:
            full_path = _join_route_paths("", m_py.group("path"))
            return _GroundedEndpoint(
                m_py.group("method").upper(), full_path, params, prefer_json, ref
            )

        m_py_route = _PY_ROUTE_RE.search(snippet)
        if m_py_route:
            rest = m_py_route.group("rest") or ""
            methods_match = re.search(r"methods\s*=\s*[\[\(]([^\]\)]+)", rest)
            method = "GET"
            if methods_match:
                verbs = re.findall(r"GET|POST|PUT|DELETE|PATCH", methods_match.group(1), re.I)
                if verbs:
                    method = verbs[0].upper()
            full_path = _join_route_paths("", m_py_route.group("path"))
            return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        # 6. Go (Gin / Echo / Chi / Fiber / net/http)
        m_go = _GO_ROUTE_RE.search(snippet)
        if m_go:
            raw_m = m_go.group("method").upper()
            method = ("POST" if prefer_json else "GET") if raw_m == "HANDLEFUNC" else raw_m
            full_path = _join_route_paths("", m_go.group("path"))
            return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        # 7. JS / TS Express / Fastify / NestJS
        m_js = _JS_ROUTE_RE.search(snippet)
        if m_js:
            raw_m = m_js.group("method").upper()
            method = ("POST" if prefer_json else "GET") if raw_m == "ALL" else raw_m
            full_path = _join_route_paths("", m_js.group("path"))
            return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        m_nest = _NEST_METHOD_RE.search(snippet)
        if m_nest:
            sub = m_nest.group("path") or ""
            full_path = _join_route_paths(prefix, sub)
            if sub or prefix:
                return _GroundedEndpoint(
                    m_nest.group("method").upper(), full_path, params, prefer_json, ref
                )

        # 8. PHP Laravel / Symfony
        m_php = _PHP_LARAVEL_RE.search(snippet)
        if m_php:
            raw_m = m_php.group("method").upper()
            method = ("POST" if prefer_json else "GET") if raw_m == "ANY" else raw_m
            full_path = _join_route_paths("", m_php.group("path"))
            return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        m_sym = _PHP_SYMFONY_RE.search(snippet)
        if m_sym:
            rest = m_sym.group("rest") or ""
            verbs = re.findall(r"GET|POST|PUT|DELETE|PATCH", rest, re.I)
            method = verbs[0].upper() if verbs else ("POST" if prefer_json else "GET")
            full_path = _join_route_paths("", m_sym.group("path"))
            return _GroundedEndpoint(method, full_path, params, prefer_json, ref)

        # 9. Ruby Rails / Sinatra
        m_rb = _RUBY_ROUTE_RE.search(snippet)
        if m_rb:
            full_path = _join_route_paths("", m_rb.group("path"))
            return _GroundedEndpoint(
                m_rb.group("method").upper(), full_path, params, prefer_json, ref
            )

    # 10. Explicit grounded HTTP verb + path inside an evidence_chain explanation (never filesystem paths)
    for step in ordered_steps:
        explanation = step.explanation or ""
        for match in _EXPLICIT_HTTP_VERB_PATH_RE.finditer(explanation):
            candidate_path = match.group("path").rstrip(".,;:)")
            if not _looks_like_fs_path(candidate_path):
                f_path = _norm_path(step.file_path)
                ref = f"{f_path}:{step.line_start}" if f_path else None
                return _GroundedEndpoint(
                    match.group("method").upper(),
                    candidate_path,
                    params,
                    prefer_json,
                    ref,
                )

    return None
