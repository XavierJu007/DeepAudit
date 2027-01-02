"""Shared regex patterns, data structures, and path/evidence helpers for PoC synthesis."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any

from ..blackboard.models import CandidateFinding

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


def _is_non_http_lifecycle_finding(finding: CandidateFinding) -> bool:
    source_steps = [s for s in finding.evidence_chain if s.role == "source"]
    target_steps = source_steps or list(finding.evidence_chain[:1])
    texts = [s.code_snippet for s in target_steps if s.code_snippet]
    if not texts:
        return False
    joined = "\n".join(texts)
    return bool(_NON_HTTP_LIFECYCLE_RE.search(joined))
