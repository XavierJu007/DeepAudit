"""Deterministic static verification template synthesis and artifact provenance helpers.

Produces grounded verification request templates (curl + raw HTTP/1.1 Burp Repeater blocks)
for findings with an evidenced HTTP endpoint, or code-level verification steps for non-HTTP
findings, while never fabricating execution output, routes, or credentials.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .agents.prompts import is_chinese_output
from .auth_poc_harness import build_authenticated_poc_steps, detect_auth_bootstrap
from .blackboard.models import CandidateFinding

_HTTP_REQUEST_LINE_RE = re.compile(
    r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*|https?://\S+)\s+HTTP/(?:1\.[01]|2)\s*$"
)
_CURL_START_RE = re.compile(r"^\s*(?:\$\s+)?curl(?:\s|$)")
_SCRIPT_INDICATOR_RE = re.compile(
    r"(?m)(?:^#!\s*/|^\s*(?:import\s+\w+|from\s+[\w.]+\s+import\s+|def\s+\w+\s*\(|async\s+def\s+|"
    r"class\s+\w+|function\s+\w+|const\s+\w+\s*=|let\s+\w+\s*=|var\s+\w+\s*=|<\?php|"
    r"package\s+\w+|public\s+class\s+|python3?\s+|node\s+|pytest\s+|sh\s+|bash\s+)|"
    r"\b(?:print\s*\(|assert\s+|urllib\.request|requests\.(?:get|post|put|delete|request)\b))"
)
_NON_HTTP_LIFECYCLE_RE = re.compile(
    r"@(?:PostConstruct|PreDestroy|Scheduled|EventListener|Async)\b|"
    r"\b(?:CommandLineRunner|ApplicationRunner|InitializingBean|ServletContextListener)\b|"
    r"if\s+__name__\s*==\s*['\"]__main__['\"]|"
    r"\bpublic\s+static\s+void\s+main\s*\("
)
_FS_PATH_PREFIXES = (
    "/etc/",
    "/tmp/",
    "/var/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/opt/",
    "/proc/",
    "/dev/",
    "/sys/",
    "/home/",
    "/root/",
    "/workspace/",
)

# Framework route extractors for grounded evidence_chain snippets
_SPRING_METHOD_ANN_RE = re.compile(
    r"@(?P<ann>GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*(?:\((?P<args>[^)]*)\))?"
)
_SPRING_REQ_MAP_RE = re.compile(r"@RequestMapping\s*(?:\((?P<args>[^)]*)\))?")
_SPRING_REQ_METHOD_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)")
_JAXRS_PATH_RE = re.compile(r"@Path\s*\(\s*[\"']([^\"']+)[\"']\s*\)")
_JAXRS_METHOD_RE = re.compile(r"@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b")
_WEB_SERVLET_RE = re.compile(
    r"@WebServlet\s*\((?:[^)]*(?:value|urlPatterns)\s*=\s*)?(?:\{\s*)?[\"']([^\"']+)[\"']"
)
_PY_DECORATOR_RE = re.compile(
    r"@[\w.]+\.(?P<method>get|post|put|delete|patch|head|options)\s*\(\s*[\"'](?P<path>[^\"']+)[\"']",
    re.I,
)
_PY_ROUTE_RE = re.compile(
    r"@[\w.]+\.route\s*\(\s*[\"'](?P<path>[^\"']+)[\"'](?P<rest>[^)]*)\)",
    re.I,
)
_GO_ROUTE_RE = re.compile(
    r"\b[\w.]+\.(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Get|Post|Put|Delete|Patch|HandleFunc)\s*"
    r"\(\s*[\"'](?P<path>/[^\"']*)[\"']"
)
_JS_ROUTE_RE = re.compile(
    r"\b(?:app|router|fastify|server|route)\.(?P<method>get|post|put|delete|patch|all)\s*"
    r"\(\s*[\"'`](?P<path>/[^\"'`]*)[\"'`]",
    re.I,
)
_NEST_CTRL_RE = re.compile(r"@Controller\s*\(\s*[\"']([^\"']*)[\"']\s*\)")
_NEST_METHOD_RE = re.compile(
    r"@(?P<method>Get|Post|Put|Delete|Patch)\s*\(\s*(?:[\"'](?P<path>[^\"']*)[\"'])?\s*\)"
)
_PHP_LARAVEL_RE = re.compile(
    r"Route::(?P<method>get|post|put|delete|patch|any)\s*\(\s*[\"'](?P<path>[^\"']+)[\"']",
    re.I,
)
_PHP_SYMFONY_RE = re.compile(
    r"#\[Route\s*\(\s*[\"'](?P<path>[^\"']+)[\"'](?P<rest>[^\]]*)\]",
    re.I,
)
_RUBY_ROUTE_RE = re.compile(
    r"(?m)^\s*(?P<method>get|post|put|delete|patch)\s+[\"'](?P<path>/[^\"']*)[\"']"
)
_EXPLICIT_HTTP_VERB_PATH_RE = re.compile(
    r"\b(?P<method>GET|POST|PUT|DELETE|PATCH)\s+(?P<path>/[A-Za-z0-9_./{}:-]+)"
)
_QUOTED_PATH_RE = re.compile(r"[\"']([^\"']+)[\"']")
_PATH_PARAM_RE = re.compile(r"\{([A-Za-z_][\w-]*)(?::[^}]*)?\}|:([A-Za-z_][\w-]*)")

# Grounded parameter extractors
_PARAM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"@RequestParam\s*\(\s*(?:(?:value|name)\s*=\s*)?[\"']([A-Za-z_][\w.-]*)[\"']"),
    re.compile(r"@PathVariable\s*\(\s*(?:(?:value|name)\s*=\s*)?[\"']([A-Za-z_][\w.-]*)[\"']"),
    re.compile(r"getParameter\s*\(\s*[\"']([A-Za-z_][\w.-]*)[\"']\s*\)"),
    re.compile(
        r"request\.(?:args|form|values|json|GET|POST|query_params)\.get\s*\(\s*[\"']([A-Za-z_][\w.-]*)[\"']"
    ),
    re.compile(r"request\.(?:args|form|GET|POST)\[\s*[\"']([A-Za-z_][\w.-]*)[\"']\s*\]"),
    re.compile(r"\breq\.(?:query|body|params)\.([A-Za-z_][\w]*)"),
    re.compile(
        r"\b(?:c|ctx)\.(?:Query|PostForm|Param|FormValue)\s*\(\s*[\"']([A-Za-z_][\w.-]*)[\"']"
    ),
    re.compile(r"\br\.(?:URL\.Query\(\)\.Get|FormValue)\s*\(\s*[\"']([A-Za-z_][\w.-]*)[\"']"),
    re.compile(r"\$_(?:GET|POST|REQUEST)\[\s*[\"']([A-Za-z_][\w.-]*)[\"']\s*\]"),
    re.compile(r"\$request->(?:input|query|post)\s*\(\s*[\"']([A-Za-z_][\w.-]*)[\"']"),
)
_JSON_BODY_HINT_RE = re.compile(
    r"@RequestBody\b|application/json|request\.get_json|request\.json\b|BindJSON|ShouldBindJSON|"
    r"json\.loads|JSON\.parse|Body\(|req\.body\b"
)

_SPRING_METHOD_MAP = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}


@dataclass(frozen=True)
class _GroundedEndpoint:
    method: str
    path: str
    params: tuple[str, ...]
    prefer_json: bool
    source_ref: str | None = None
    route_entry: dict[str, Any] | None = None


def _norm_path(path: str | None) -> str:
    if not path:
        return ""
    cleaned = path.strip().replace("\\", "/")
    cleaned = cleaned.removeprefix("/workspace/").removeprefix("./")
    return posixpath.normpath(cleaned) if cleaned else ""


def _join_route_paths(prefix: str, subpath: str) -> str:
    parts: list[str] = []
    for seg in (prefix, subpath):
        cleaned = (seg or "").strip().strip("/")
        if cleaned:
            parts.append(cleaned)
    return "/" + "/".join(parts) if parts else "/"


def _looks_like_fs_path(path: str) -> bool:
    low = path.lower()
    if any(low.startswith(prefix) for prefix in _FS_PATH_PREFIXES):
        return True
    if any(
        low.endswith(ext) for ext in (".java", ".py", ".go", ".ts", ".js", ".php", ".xml", ".yml")
    ):
        return True
    return False


def _extract_spring_path(args_text: str | None) -> str:
    if not args_text:
        return ""
    named = re.search(r"(?:value|path)\s*=\s*(?:\{\s*)?[\"']([^\"']*)[\"']", args_text)
    if named:
        return named.group(1).strip()
    first = _QUOTED_PATH_RE.search(args_text)
    return first.group(1).strip() if first else ""


def _symbol_matches(handler: str, symbol: str | None) -> bool:
    if not handler or not symbol:
        return False
    h = handler.strip()
    s = symbol.strip()
    if not h or not s:
        return False
    return s == h or s.endswith(f".{h}") or s.endswith(f"::{h}") or h.endswith(f".{s}")


def extract_curl_and_http(text: str | None) -> tuple[str | None, str | None]:
    """Extract curl command(s) and/or raw HTTP/1.1 request block(s) from a verification template."""
    if not text or not text.strip():
        return None, None

    lines = text.replace("\r\n", "\n").splitlines()
    curl_blocks: list[str] = []
    http_blocks: list[str] = []

    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            idx += 1
            continue

        if _CURL_START_RE.match(raw_line):
            first = re.sub(r"^\s*\$\s+", "", raw_line).strip()
            block = [first]
            cont = first.endswith("\\")
            idx += 1
            while idx < len(lines) and cont:
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if not nxt_stripped or nxt_stripped.startswith("```"):
                    break
                block.append(nxt.rstrip())
                cont = nxt_stripped.endswith("\\")
                idx += 1
            curl_blocks.append("\n".join(block).strip())
            continue

        if _HTTP_REQUEST_LINE_RE.match(raw_line):
            block = [stripped]
            idx += 1
            while idx < len(lines):
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if nxt_stripped.startswith("```"):
                    break
                if nxt_stripped.startswith("# ") and (
                    "curl" in nxt_stripped.lower()
                    or "burp" in nxt_stripped.lower()
                    or "step " in nxt_stripped.lower()
                ):
                    break
                if _CURL_START_RE.match(nxt) or _HTTP_REQUEST_LINE_RE.match(nxt):
                    break
                block.append(nxt.rstrip())
                idx += 1
            while block and not block[-1].strip():
                block.pop()
            if block:
                http_blocks.append("\n".join(block))
            continue

        idx += 1

    curl_command = "\n\n".join(curl_blocks) if curl_blocks else None
    http_raw = "\n\n".join(http_blocks) if http_blocks else None
    return curl_command, http_raw


def classify_poc_format(text: str | None) -> str:
    """Classify a verification script/template as 'curl', 'http_raw', 'script', or 'steps'."""
    if not text or not text.strip():
        return "steps"

    curl_command, http_raw = extract_curl_and_http(text)
    if curl_command:
        return "curl"
    if http_raw:
        return "http_raw"
    if _SCRIPT_INDICATOR_RE.search(text):
        return "script"
    return "steps"


def _collect_evidence_refs(finding: CandidateFinding) -> list[str]:
    refs: list[str] = []
    seen: set[str] = set()
    for step in finding.evidence_chain:
        path = _norm_path(step.file_path)
        if not path:
            continue
        ref = f"{path}:{step.line_start}" if step.line_start else path
        if ref not in seen:
            seen.add(ref)
            refs.append(ref)
    if not refs and finding.file_path:
        path = _norm_path(finding.file_path)
        if path:
            ref = f"{path}:{finding.line_start}" if finding.line_start else path
            refs.append(ref)
    return refs


def build_verification_artifact(
    finding: CandidateFinding,
    *,
    not_executed: bool,
    sandbox_provenance: dict[str, Any] | None = None,
    auth_bootstrap: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the standardized verification_artifact JSON object for persistence and API output."""
    poc_text = (finding.poc_script or "").strip() or None
    curl_command, http_raw = extract_curl_and_http(poc_text)
    fmt = classify_poc_format(poc_text)
    expected_observation = (finding.expected_observation or "").strip() or None
    artifact: dict[str, Any] = {
        "kind": "static_request_template" if not_executed else "sandbox_executed",
        "not_executed": bool(not_executed),
        "format": fmt,
        "curl_command": curl_command,
        "http_raw": http_raw,
        "expected_observation": expected_observation,
        "evidence_refs": _collect_evidence_refs(finding),
        "sandbox_provenance": None
        if not_executed
        else (dict(sandbox_provenance) if sandbox_provenance else None),
    }
    if isinstance(auth_bootstrap, dict) and auth_bootstrap.get("requires_auth") is True:
        artifact["auth_bootstrap"] = dict(auth_bootstrap)
    return artifact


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


def _is_non_http_lifecycle_finding(finding: CandidateFinding) -> bool:
    source_steps = [s for s in finding.evidence_chain if s.role == "source"]
    target_steps = source_steps or list(finding.evidence_chain[:1])
    texts = [s.code_snippet for s in target_steps if s.code_snippet]
    if not texts:
        return False
    joined = "\n".join(texts)
    return bool(_NON_HTTP_LIFECYCLE_RE.search(joined))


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


def _prepare_request_parts(endpoint: _GroundedEndpoint) -> tuple[str, str, str | None, str]:
    method = endpoint.method.upper()
    rendered_path = _PATH_PARAM_RE.sub("<PARAM_VALUE>", endpoint.path)
    has_path_placeholder = "<PARAM_VALUE>" in rendered_path

    primary_params = list(endpoint.params)
    if not primary_params and not has_path_placeholder:
        primary_params = ["param"]

    use_body = method in {"POST", "PUT", "PATCH"}
    query_str = ""
    body_str = ""
    content_type: str | None = None

    if use_body:
        if endpoint.prefer_json:
            content_type = "application/json"
            body_obj = dict.fromkeys(primary_params or ["input"], "<PARAM_VALUE>")
            body_str = json.dumps(body_obj, ensure_ascii=False)
        else:
            content_type = "application/x-www-form-urlencoded"
            body_str = "&".join(f"{name}=<PARAM_VALUE>" for name in (primary_params or ["input"]))
    elif primary_params:
        query_str = "&".join(f"{name}=<PARAM_VALUE>" for name in primary_params)

    target_uri = f"{rendered_path}?{query_str}" if query_str else rendered_path
    return method, target_uri, content_type, body_str


def _render_http_template(
    endpoint: _GroundedEndpoint,
    *,
    auth_bootstrap: dict[str, Any] | None = None,
    zh: bool = False,
) -> tuple[str, list[str] | None]:
    method, target_uri, content_type, body_str = _prepare_request_parts(endpoint)

    if isinstance(auth_bootstrap, dict) and auth_bootstrap.get("requires_auth") is True:
        auth_poc = build_authenticated_poc_steps(
            method=method,
            target_uri=target_uri,
            auth_bootstrap=auth_bootstrap,
            content_type=content_type,
            body_str=body_str,
            params=endpoint.params,
            zh=zh,
        )
        return str(auth_poc["poc_script"]), list(auth_poc["reproduction_steps"])

    # Build curl block
    curl_lines = [f"curl -i -sS -X {method} 'http://<TARGET_HOST>{target_uri}' \\"]
    if content_type:
        curl_lines.append(f"  -H 'Content-Type: {content_type}' \\")
    if body_str:
        curl_lines.append("  -H 'Authorization: <AUTH_HEADER_OR_COOKIE>' \\")
        if content_type == "application/json":
            curl_lines.append(f"  --data-raw '{body_str}'")
        else:
            curl_lines.append(f"  --data '{body_str}'")
    else:
        curl_lines.append("  -H 'Authorization: <AUTH_HEADER_OR_COOKIE>'")
    curl_block = "\n".join(curl_lines)

    # Build raw HTTP/1.1 Burp Repeater block
    http_lines = [
        f"{method} {target_uri} HTTP/1.1",
        "Host: <TARGET_HOST>",
        "Authorization: <AUTH_HEADER_OR_COOKIE>",
    ]
    if content_type:
        http_lines.append(f"Content-Type: {content_type}")
    if body_str:
        http_lines.append("")
        http_lines.append(body_str)
    http_block = "\n".join(http_lines)

    rendered = (
        "# Static Verification Request Template (Not Executed)\n"
        "# curl\n"
        f"{curl_block}\n\n"
        "# Burp Repeater (HTTP/1.1)\n"
        f"{http_block}"
    )
    return rendered, None


def _expected_observation_for_finding(
    finding: CandidateFinding,
    *,
    has_http: bool,
    zh: bool,
) -> str:
    cwe = (finding.cwe_id or "").upper().strip()
    vtype = (finding.vulnerability_type or "").lower()
    sink_ref = (
        f"{_norm_path(finding.file_path)}:{finding.line_start}"
        if finding.file_path and finding.line_start
        else _norm_path(finding.file_path) or "the cited sink"
    )

    if cwe == "CWE-89" or "sql" in vtype:
        return (
            f"在授权测试环境中替换 <PARAM_VALUE> 发送对比请求时，响应结果集、布尔/时延差异或数据库查询日志（位于 {sink_ref}）反映输入改变了 SQL 查询结构（静态推导预期，未实际执行）。"
            if zh
            else f"When comparing benign vs. boundary values for <PARAM_VALUE> in an authorized test environment, response row counts, timing/boolean behavior, or DB logs at {sink_ref} indicate the input alters the SQL query structure (static expectation; not executed)."
        )
    if cwe in {"CWE-22", "CWE-23", "CWE-36"} or "traversal" in vtype or "path" in vtype:
        return (
            f"在授权测试环境中向 {sink_ref} 传入受控路径边界输入时，服务端未拒绝越界路径解析并尝试读取或写入基目录之外的目标路径（静态推导预期，未实际执行）。"
            if zh
            else f"When supplying a controlled path boundary test value to {sink_ref} in an authorized test environment, path normalization fails to confine resolution within the intended base directory (static expectation; not executed)."
        )
    if cwe in {"CWE-78", "CWE-77", "CWE-94", "CWE-917", "CWE-1336"} or any(
        k in vtype for k in ("command", "code_injection", "rce", "ssti", "expression")
    ):
        return (
            f"在授权测试环境中向 {sink_ref} 提供无害表达式或受控标记值时，响应内容或服务端进程/日志出现对应的求值或执行痕迹（静态推导预期，未实际执行）。"
            if zh
            else f"When supplying a benign marker or harmless test expression to {sink_ref} in an authorized test environment, the response or server telemetry reflects evaluation/execution at the sink (static expectation; not executed)."
        )
    if cwe == "CWE-918" or "ssrf" in vtype:
        return (
            f"在授权测试环境中将 <PARAM_VALUE> 指向受控测试回调地址时，服务端在 {sink_ref} 发起出站请求且受控监听器收到对应访问记录（静态推导预期，未实际执行）。"
            if zh
            else f"When pointing <PARAM_VALUE> to an authorized test listener, the server initiates an outbound request at {sink_ref} and the listener records the request (static expectation; not executed)."
        )
    if cwe == "CWE-502" or "deserial" in vtype:
        return (
            f"在授权测试环境中向 {sink_ref} 提交受控序列化测试数据时，反序列化入口在无类型白名单校验的情况下完成对象实例化并触发预期回调/异常日志（静态推导预期，未实际执行）。"
            if zh
            else f"When submitting a controlled serialized test object to {sink_ref} in an authorized test environment, the deserializer instantiates untrusted types without allowlist rejection (static expectation; not executed)."
        )
    if cwe in {"CWE-284", "CWE-287", "CWE-306", "CWE-639", "CWE-862", "CWE-863"} or any(
        k in vtype for k in ("auth", "idor", "access_control", "privilege")
    ):
        return (
            f"在授权测试环境中使用低权限凭据或未携带目标资源权限上下文访问 {sink_ref} 时，接口仍返回 HTTP 200 及越权资源数据或完成状态变更，而非返回 401/403（静态推导预期，未实际执行）。"
            if zh
            else f"When invoking {sink_ref} in an authorized test environment with a lower-privileged session or cross-tenant identifier, the handler succeeds (e.g. HTTP 200) instead of rejecting with 401/403 (static expectation; not executed)."
        )
    if cwe == "CWE-79" or "xss" in vtype:
        return (
            "在授权测试环境中提交无害 HTML 边界标记后，响应页面或前端渲染上下文未进行输出编码，原文出现在 DOM/HTML 响应中（静态推导预期，未实际执行）。"
            if zh
            else "When submitting a benign HTML marker in an authorized test environment, the marker is reflected or rendered unencoded in the response/DOM context (static expectation; not executed)."
        )
    if cwe == "CWE-434" or "upload" in vtype:
        return (
            f"在授权测试环境中上传受控非预期扩展名/MIME 测试文件时，{sink_ref} 未拦截并落盘至可访问目录（静态推导预期，未实际执行）。"
            if zh
            else f"When uploading a controlled test file with a disallowed extension/type in an authorized test environment, {sink_ref} persists it without strict type/location enforcement (static expectation; not executed)."
        )

    if has_http:
        return (
            f"在授权测试环境中替换占位符发送该请求后，服务端沿证据链执行至 {sink_ref} 并返回符合该缺陷特征的响应状态、数据变化或服务端日志（静态推导预期，未实际执行）。"
            if zh
            else f"After replacing placeholders and sending the request in an authorized test environment, execution reaches {sink_ref} and produces the expected status, data, or telemetry confirming the flaw (static expectation; not executed)."
        )
    return (
        f"在授权测试或单元测试环境中按上述代码路径触发 {sink_ref} 后，可观察到缺少防护校验导致的不安全状态变更或异常行为（静态推导预期，未实际执行）。"
        if zh
        else f"When exercising the cited call path into {sink_ref} in an authorized test environment, the missing guard allows the unsafe behavior or state change to be observed (static expectation; not executed)."
    )


def _build_reproduction_steps(
    finding: CandidateFinding,
    endpoint: _GroundedEndpoint | None,
    *,
    zh: bool,
    auth_steps: list[str] | None = None,
) -> list[str]:
    steps: list[str] = []
    if auth_steps:
        steps.extend(auth_steps)
    elif endpoint is not None:
        param_desc = ", ".join(endpoint.params) if endpoint.params else "<PARAM_VALUE>"
        if zh:
            steps.append(
                "准备授权测试环境，将模板中的 <TARGET_HOST> 替换为测试服务地址，并将 <AUTH_HEADER_OR_COOKIE> 替换为有效测试会话凭据。"
            )
            steps.append(
                f"使用 curl 或 Burp Repeater 向 {endpoint.method} {endpoint.path} 发送静态请求模板，并将受控测试值填入参数 {param_desc}（<PARAM_VALUE>）。"
            )
        else:
            steps.append(
                "Prepare an authorized test environment and replace <TARGET_HOST> and <AUTH_HEADER_OR_COOKIE> with test-instance values."
            )
            steps.append(
                f"Send the static request template to {endpoint.method} {endpoint.path} via curl or Burp Repeater with a controlled test value for {param_desc} (<PARAM_VALUE>)."
            )
    else:
        source = finding.evidence_chain[0] if finding.evidence_chain else None
        source_loc = (
            f"{_norm_path(source.file_path)}:{source.line_start}"
            if source
            else (
                f"{_norm_path(finding.file_path)}:{finding.line_start}"
                if finding.file_path and finding.line_start
                else _norm_path(finding.file_path) or "target module"
            )
        )
        source_sym = (source.symbol if source else finding.symbol_name) or ""
        sym_suffix = f" ({source_sym})" if source_sym else ""
        if zh:
            steps.append(
                f"在授权本地/测试环境中加载代码并定位非 HTTP 触发入口 {source_loc}{sym_suffix}。"
            )
            steps.append(
                "构造受控输入或配置前置条件，通过单元测试、CLI 调用或应用生命周期钩子触发该代码路径。"
            )
        else:
            steps.append(
                f"In an authorized local or test environment, locate the non-HTTP entry point at {source_loc}{sym_suffix}."
            )
            steps.append(
                "Trigger the code path with controlled input or preconditions via a targeted unit test, CLI invocation, or application lifecycle hook."
            )

    # Cite grounded propagation/sink hops cleanly
    if finding.evidence_chain:
        hop_refs = [
            f"{_norm_path(s.file_path)}:{s.line_start}" + (f" ({s.symbol})" if s.symbol else "")
            for s in finding.evidence_chain
        ]
        chain_str = " -> ".join(hop_refs)
        if zh:
            steps.append(
                f"核对数据流与触发点：{chain_str}，确认输入在到达最终汇聚点前未经过有效校验或隔离。"
            )
        else:
            steps.append(
                f"Verify propagation along the grounded hops ({chain_str}) and confirm no effective guard blocks the input before the sink."
            )
    return steps


def synthesize_static_verification_template(
    finding: CandidateFinding,
    *,
    route_matrix: list[dict[str, Any]] | None = None,
    output_language: str | None = None,
    project_root: Path | None = None,
    recon_model: dict[str, Any] | None = None,
    auth_bootstrap: dict[str, Any] | None = None,
) -> tuple[str | None, list[str], str | None, dict[str, Any]]:
    """Deterministically synthesize a grounded static verification template when missing.

    Returns ``(poc_script, reproduction_steps, expected_observation, verification_artifact)``.
    Never fabricates dynamic execution output, routes, or credentials.
    """
    if finding.critic_verdict == "rejected_fp":
        artifact = build_verification_artifact(finding, not_executed=True, sandbox_provenance=None)
        return None, [], None, artifact

    zh = is_chinese_output(output_language)
    existing_poc = (finding.poc_script or "").strip() or None
    existing_steps = [s.strip() for s in (finding.reproduction_steps or []) if s and s.strip()]
    existing_obs = (finding.expected_observation or "").strip() or None

    params, prefer_json = _extract_params_and_body_hint(finding)
    endpoint: _GroundedEndpoint | None = None
    if not _is_non_http_lifecycle_finding(finding):
        endpoint = _match_route_matrix(finding, route_matrix, params, prefer_json)
        if endpoint is None:
            endpoint = _extract_endpoint_from_evidence(finding, params, prefer_json)

    effective_auth: dict[str, Any] | None = None
    if endpoint is not None:
        if isinstance(auth_bootstrap, dict):
            effective_auth = auth_bootstrap if auth_bootstrap.get("requires_auth") is True else None
        else:
            detected = detect_auth_bootstrap(
                project_root,
                recon_model=recon_model,
                finding=finding,
                route_entry=endpoint.route_entry,
            )
            if isinstance(detected, dict) and detected.get("requires_auth") is True:
                effective_auth = detected

    poc_script = existing_poc
    auth_steps: list[str] | None = None
    if poc_script is None and endpoint is not None:
        poc_script, auth_steps = _render_http_template(
            endpoint,
            auth_bootstrap=effective_auth,
            zh=zh,
        )

    reproduction_steps = existing_steps or _build_reproduction_steps(
        finding, endpoint, zh=zh, auth_steps=auth_steps
    )
    expected_observation = existing_obs or _expected_observation_for_finding(
        finding, has_http=bool(endpoint or poc_script), zh=zh
    )

    preview = finding.model_copy(
        update={
            "poc_script": poc_script,
            "reproduction_steps": reproduction_steps,
            "expected_observation": expected_observation,
        }
    )
    artifact = build_verification_artifact(
        preview,
        not_executed=True,
        sandbox_provenance=None,
        auth_bootstrap=effective_auth,
    )
    return poc_script, reproduction_steps, expected_observation, artifact


__all__ = [
    "build_verification_artifact",
    "classify_poc_format",
    "extract_curl_and_http",
    "synthesize_static_verification_template",
]
