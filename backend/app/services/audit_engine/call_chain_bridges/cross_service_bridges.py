"""Cross-service RPC, message-queue, and container/K8s manifest call-chain bridges.

Strictly stdlib-only with zero imports outside ``call_chain_bridges/`` so
``audit_engine`` retains its Tarjan zero-cycle architecture invariant.

Covers five deterministic cross-service / infrastructure families with bounded caps,
repo-relative POSIX paths, and comment-stripped negative controls:
1. Spring Cloud OpenFeign (``@FeignClient`` -> matching Spring HTTP provider)
2. Apache Dubbo (``@DubboReference`` / ``@Reference`` -> ``@DubboService`` / ``@Service``)
3. gRPC (``.proto`` ``service``/``rpc`` definitions linking Go/Java/Python clients & servers)
4. Kafka / RabbitMQ (producers -> ``@KafkaListener`` / ``@RabbitListener`` / consumers)
5. Docker Compose / Kubernetes manifests (privileged containers, ``hostNetwork: true``,
   exposed sensitive internal ports, wildcard RBAC ``verbs: ["*"]`` / ``cluster-admin``).
"""

from __future__ import annotations

import os
import posixpath
import re
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

MAX_WALK_FILES = 6000
MAX_PROTO_FILES = 200
MAX_MANIFEST_FILES = 200
MAX_FILE_BYTES = 512 * 1024
MAX_EDGES_PER_FAMILY = 200
MAX_INFRA_FINDINGS = 100

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "vendor",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
    }
)

_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|testdata|fixtures)(?:/|$)"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.(?:py|go)$"
    r"|Tests?\.(?:java|kt)$"
    r"|\.(?:test|spec)\.[cm]?[jt]sx?$",
    re.I,
)

_SENSITIVE_INTERNAL_PORTS = frozenset(
    {
        22,
        23,
        2375,
        2376,
        3306,
        3389,
        5432,
        5672,
        6379,
        6443,
        9092,
        9200,
        9300,
        10250,
        11211,
        15672,
        27017,
    }
)

_SPRING_METHOD_MAP = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}

_FEIGN_CLIENT_RE = re.compile(r"@FeignClient\b(?:\s*\((?P<args>[^)]*)\))?", re.S)
_SPRING_CTRL_RE = re.compile(r"@(?:RestController|Controller)\b")
_SPRING_REQ_MAP_RE = re.compile(r"@RequestMapping\b(?:\s*\((?P<args>[^)]*)\))?", re.S)
_SPRING_METHOD_MAP_RE = re.compile(
    r"@(?P<ann>GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b(?:\s*\((?P<args>[^)]*)\))?",
    re.S,
)
_SPRING_REQ_VERB_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)")
_PATH_VAR_RE = re.compile(r"\{[^}]+\}")

_DUBBO_SERVICE_RE = re.compile(
    r"@(?:[a-z_][\w.]*\.)?(?P<ann>DubboService|Service)\b(?:\s*\((?P<args>[^)]*)\))?", re.S
)
_DUBBO_REF_RE = re.compile(
    r"@(?:[a-z_][\w.]*\.)?(?P<ann>DubboReference|Reference)\b(?:\s*\((?P<args>[^)]*)\))?\s*"
    r"(?:(?:private|protected|public|final|volatile|transient)\s+)*"
    r"(?P<type>[A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+(?P<field>[A-Za-z_][A-Za-z0-9_]*)\s*[;=]",
    re.S,
)
_DUBBO_IMPORT_RE = re.compile(r"\b(?:org\.apache\.dubbo|com\.alibaba\.dubbo)\b")
_JAVA_IMPLEMENTS_RE = re.compile(r"\bimplements\s+([^{]+)")

_PROTO_PACKAGE_RE = re.compile(r"\bpackage\s+([A-Za-z_][\w.]*)\s*;")
_PROTO_SERVICE_RE = re.compile(r"\bservice\s+([A-Za-z_]\w*)\s*\{")
_PROTO_RPC_RE = re.compile(
    r"\brpc\s+([A-Za-z_]\w*)\s*\(\s*(?:stream\s+)?([A-Za-z_][\w.]*)\s*\)\s*"
    r"returns\s*\(\s*(?:stream\s+)?([A-Za-z_][\w.]*)\s*\)"
)

_KAFKA_LISTENER_RE = re.compile(r"@KafkaListener\s*\((?P<args>[^)]*)\)", re.S)
_RABBIT_LISTENER_RE = re.compile(r"@RabbitListener\s*\((?P<args>[^)]*)\)", re.S)
_JAVA_CONST_STR_RE = re.compile(
    r"""(?:static\s+final|final\s+static|const|val)\s+(?:String\s+)?([A-Za-z_]\w*)\s*=\s*["']([^"'\n]{1,120})["']"""
)
_PY_CONST_STR_RE = re.compile(
    r"""^\s*([A-Z][A-Z0-9_]{1,60})\s*(?::\s*str)?\s*=\s*["']([^"'\n]{1,120})["']""",
    re.M,
)
_GO_CONST_STR_RE = re.compile(
    r"""^\s*(?:const\s+)?([A-Za-z_]\w*)\s*(?:string\s*)?=\s*["'`]([^"'`\n]{1,120})["'`]""",
    re.M,
)
_JS_CONST_STR_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*["'`]([^"'`\n]{1,120})["'`]"""
)

_NON_MQ_SEND_RECEIVERS = frozenset(
    {
        "res",
        "resp",
        "response",
        "reply",
        "ws",
        "socket",
        "sock",
        "conn",
        "http",
        "mail",
        "mailer",
        "email",
        "sms",
        "notifier",
    }
)

_COMPOSE_FILE_RE = re.compile(r"^(?:docker-)?compose[^/]*\.ya?ml$", re.I)
_K8S_PATH_RE = re.compile(
    r"(?:^|/)(?:k8s|kubernetes|manifests|deploy(?:ment)?s?)/[^/].*\.ya?ml$|\.k8s\.ya?ml$",
    re.I,
)
_COMPOSE_PRIV_RE = re.compile(r"(?i)^\s*privileged\s*:\s*true\s*$")
_COMPOSE_HOST_NET_RE = re.compile(r"""(?i)^\s*network_mode\s*:\s*["']?host["']?\s*$""")
_K8S_PRIV_RE = re.compile(r"(?i)^\s*privileged\s*:\s*true\s*$")
_K8S_HOST_NET_RE = re.compile(r"(?i)^\s*hostNetwork\s*:\s*true\s*$")
_K8S_HOST_PORT_RE = re.compile(r"(?i)^\s*-?\s*hostPort\s*:\s*(\d+)\s*$")
_K8S_KIND_RE = re.compile(r"""^\s*kind\s*:\s*["']?([A-Za-z_]\w*)["']?\s*$""")
_K8S_API_VERSION_RE = re.compile(r"""^\s*apiVersion\s*:\s*\S+""")
_K8S_SVC_TYPE_RE = re.compile(r"""(?i)^\s*type\s*:\s*["']?(NodePort|LoadBalancer)["']?\s*$""")
_K8S_SVC_PORT_RE = re.compile(r"""(?i)^\s*-?\s*(?:port|targetPort)\s*:\s*(\d+)\s*$""")
_K8S_INLINE_WILDCARD_VERBS_RE = re.compile(
    r"""(?i)^\s*-?\s*verbs\s*:\s*\[[^\]]*(?:["']\*["']|[\s,\[]\*(?=[\s,\]]))"""
)
_K8S_VERBS_HEADER_RE = re.compile(r"(?i)^\s*-?\s*verbs\s*:\s*$")
_K8S_WILDCARD_ITEM_RE = re.compile(r"""^\s*-\s*["']?\*["']?\s*$""")
_K8S_CLUSTER_ADMIN_RE = re.compile(r"""(?i)^\s*name\s*:\s*["']?cluster-admin["']?\s*$""")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def strip_comments_preserve_lines(text: str, style: str = "c") -> str:
    """Strip comments while preserving line numbers and quoted string literals.

    Supported styles:
    - ``"c"``: ``//`` line comments and ``/* ... */`` block comments (Java/Kotlin/Go/JS/TS/Proto)
    - ``"hash"``: ``#`` comments (Python)
    - ``"yaml"``: ``#`` YAML comments (at start-of-line or preceded by whitespace outside quotes)
    """
    if not text:
        return ""
    if style == "c":
        return _strip_c_comments(text)
    if style == "yaml":
        return _strip_hash_comments(text, yaml_mode=True)
    return _strip_hash_comments(text, yaml_mode=False)


def _strip_c_comments(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "`":
                    break
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                out.append("  ")
                i += 2
                while i < n and text[i] != "\n":
                    out.append(" ")
                    i += 1
                continue
            if nxt == "*":
                out.append("  ")
                i += 2
                while i < n:
                    if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        out.append("  ")
                        i += 2
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_hash_comments(text: str, *, yaml_mode: bool) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if not yaml_mode and ch in ('"', "'") and text[i : i + 3] in ('"""', "'''"):
            delim = text[i : i + 3]
            out.append(delim)
            i += 3
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i : i + 2])
                    i += 2
                    continue
                if text[i : i + 3] == delim:
                    out.append(delim)
                    i += 3
                    break
                out.append(text[i])
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and not (yaml_mode and quote == "'") and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    if yaml_mode and quote == "'" and i + 1 < n and text[i + 1] == "'":
                        i += 1
                        out.append(text[i])
                    else:
                        i += 1
                        break
                i += 1
            continue
        if ch == "#":
            if not yaml_mode or i == 0 or text[i - 1] in (" ", "\t", "\n", "\r"):
                while i < n and text[i] != "\n":
                    out.append(" ")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _safe_rel(raw: str | Path | None, root: Path) -> str:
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
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


_WALK_TOKEN_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[^a-zA-Z0-9]+")
_WALK_ENTRYPOINT_STEMS = frozenset(
    {"main", "app", "server", "index", "routes", "router", "application", "program", "handler"}
)
_WALK_CRITICAL_TOKENS = frozenset(
    {"auth", "authz", "oauth", "jwt", "session", "rbac", "admin", "security", "crypto", "token"}
)
_WALK_SURFACE_TOKENS = frozenset(
    {
        "controller",
        "controllers",
        "route",
        "routes",
        "router",
        "api",
        "handler",
        "handlers",
        "service",
        "services",
        "gateway",
        "grpc",
        "rpc",
        "feign",
        "dubbo",
        "consumer",
        "producer",
        "listener",
        "k8s",
        "kubernetes",
        "manifests",
        "deploy",
    }
)


def _walk_priority_key(item: tuple[str, Path]) -> tuple[int, str]:
    rel = item[0]
    lower = rel.lower()
    score = 0
    stem = posixpath.splitext(posixpath.basename(rel))[0].lower()
    if lower.endswith((".proto", ".yml", ".yaml")):
        score += 40
    if stem in _WALK_ENTRYPOINT_STEMS:
        score += 35
    tokens = {tok.lower() for tok in _WALK_TOKEN_SPLIT_RE.split(rel) if tok}
    if tokens & _WALK_CRITICAL_TOKENS:
        score += 30
    if tokens & _WALK_SURFACE_TOKENS:
        score += 20
    score += max(0, 4 - rel.count("/"))
    return (-score, rel)


def _walk_repo_files(
    repo_root: Path,
    *,
    max_files: int = MAX_WALK_FILES,
    skip_tests: bool = True,
) -> list[tuple[str, Path]]:
    root = repo_root.resolve(strict=False)
    if not root.is_dir() or max_files <= 0:
        return []
    results: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in _SKIP_DIRS:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = _safe_rel(child.relative_to(root).as_posix(), root)
            if skip_tests and rel_dir and _TEST_PATH_RE.search(rel_dir + "/"):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = _safe_rel(fpath.relative_to(root).as_posix(), root)
            if not rel:
                continue
            if skip_tests and _TEST_PATH_RE.search(rel):
                continue
            results.append((rel, fpath))
    results.sort(key=_walk_priority_key)
    return results[:max_files]


def _read_bounded_text(path: Path, *, max_bytes: int = MAX_FILE_BYTES) -> str:
    try:
        st = path.stat()
        if st.st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _add_edge(
    graph: Any,
    src_id: str,
    dst_id: str,
    edge_kind: str,
    line: int,
    *,
    confidence: float = 0.88,
    detail: str = "",
    upgrade_direct: bool = False,
) -> bool:
    if src_id == dst_id:
        return False
    add_bridge = getattr(graph, "add_bridge_edge", None)
    if callable(add_bridge):
        return bool(
            add_bridge(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=detail,
                upgrade_direct=upgrade_direct,
            )
        )
    return False


def _record_metadata(graph: Any, bucket: str, item: dict[str, Any]) -> None:
    meta = getattr(graph, "_bridge_metadata", None)
    if meta is None:
        meta = {}
        try:
            graph._bridge_metadata = meta
        except AttributeError:
            return
    entries = meta.setdefault(bucket, [])
    if item not in entries:
        entries.append(item)


def _file_symbols(graph: Any, syms_by_file: dict[str, list[Any]], rel: str) -> list[Any]:
    raw = syms_by_file.get(rel)
    if raw:
        if isinstance(raw[0], str):
            return [graph.symbols[sid] for sid in raw if sid in graph.symbols]
        return list(raw)
    return [graph.symbols[sid] for sid in graph.by_file.get(rel, ()) if sid in graph.symbols]


def _get_lines(graph: Any, file_lines: dict[str, list[str]], rel: str) -> list[str]:
    lines = file_lines.get(rel)
    if lines is not None:
        return lines
    reader = getattr(graph, "_read_lines", None)
    return reader(rel) if callable(reader) else []


def _extract_attr_str(args_text: str | None, *keys: str, allow_positional: bool = True) -> str:
    if not args_text:
        return ""
    for key in keys:
        m = re.search(
            rf"""\b{re.escape(key)}\s*=\s*(?:\{{\s*)?["']([^"']*)["']""",
            args_text,
        )
        if m:
            return m.group(1).strip()
    if allow_positional:
        stripped = args_text.strip()
        if stripped.startswith(("{", '"', "'")):
            m = re.search(r"""["']([^"']*)["']""", stripped)
            if m:
                return m.group(1).strip()
        elif "=" not in stripped:
            m = re.search(r"""["']([^"']*)["']""", stripped)
            if m:
                return m.group(1).strip()
    return ""


def _extract_attr_list(
    args_text: str | None,
    *keys: str,
    consts: dict[str, str] | None = None,
) -> list[str]:
    if not args_text:
        return []
    consts = consts or {}
    out: list[str] = []

    def _collect_from_chunk(chunk: str) -> None:
        for lit in re.findall(r"""["']([^"'\n]{1,120})["']""", chunk):
            cleaned = lit.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
        cleaned_no_lits = re.sub(r"""["'][^"'\n]*["']""", " ", chunk)
        for ident in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cleaned_no_lits):
            val = consts.get(ident)
            if val and val not in out:
                out.append(val)

    for key in keys:
        m = re.search(
            rf"\b{re.escape(key)}\s*=\s*(\{{[^}}]*\}}|\[[^\]]*\]|\"[^\"]*\"|'[^']*'|[A-Za-z_][A-Za-z0-9_.]*)",
            args_text,
            re.S,
        )
        if m:
            _collect_from_chunk(m.group(1))
    if not out and "=" not in args_text:
        _collect_from_chunk(args_text)
    return out


def _join_http_path(prefix: str, subpath: str) -> str:
    parts: list[str] = []
    for seg in (prefix, subpath):
        cleaned = (seg or "").strip().strip("/")
        if cleaned:
            parts.append(cleaned)
    return "/" + "/".join(parts) if parts else "/"


def _canonicalize_route_path(path: str) -> str:
    norm = _join_http_path("", path)
    return _PATH_VAR_RE.sub("{}", norm).rstrip("/") or "/"


def _header_chunk(clean_lines: list[str], line_start: int, line_end: int) -> str:
    lo = max(0, line_start - 4)
    hi = min(len(clean_lines), max(line_start + 5, min(line_end, line_start + 8)))
    buf: list[str] = []
    for idx in range(lo, hi):
        line = clean_lines[idx]
        buf.append(line)
        if idx + 1 >= line_start and ("{" in line or ";" in line):
            break
    return "\n".join(buf)


def _extract_spring_route(header: str) -> tuple[str, str] | None:
    m_meth = _SPRING_METHOD_MAP_RE.search(header)
    if m_meth:
        method = _SPRING_METHOD_MAP[m_meth.group("ann")]
        sub = _extract_attr_str(m_meth.group("args"), "value", "path")
        return method, sub
    m_req = _SPRING_REQ_MAP_RE.search(header)
    if m_req:
        args = m_req.group("args") or ""
        sub = _extract_attr_str(args, "value", "path")
        verb_m = _SPRING_REQ_VERB_RE.search(args)
        method = verb_m.group(1) if verb_m else "ANY"
        return method, sub
    return None


def _extract_balanced_block(
    text: str, open_idx: int, open_ch: str, close_ch: str
) -> tuple[str, int]:
    depth = 0
    n = len(text)
    for idx in range(open_idx, n):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx], idx
    return text[open_idx + 1 :], n - 1


def _split_top_level_args(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in text:
        if quote is not None:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _resolve_string_expr(expr: str, consts: dict[str, str]) -> str:
    s = expr.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'", "`"):
        return s[1:-1].strip()
    leaf = s.rsplit(".", 1)[-1].strip()
    return consts.get(leaf, "")


def _camel_to_snake(name: str) -> str:
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1).lower()


def _lowercase_first(name: str) -> str:
    return name[:1].lower() + name[1:] if name else ""


# =====================================================================
# Family 1: Spring Cloud OpenFeign
# =====================================================================


def _apply_spring_feign_bridges(
    graph: Any,
    jvm_files: list[tuple[str, list[Any], list[str], str]],
    *,
    max_impls: int,
) -> int:
    """Link ``@FeignClient`` interface methods to matching Spring controller providers."""
    # Collect Feign client methods and Spring HTTP provider methods.
    feign_methods: list[dict[str, Any]] = []
    feign_type_methods: dict[str, dict[str, str]] = defaultdict(dict)
    providers_by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rel, syms, _lines, clean_source in jvm_files:
        clean_lines = clean_source.splitlines()
        class_nodes = [s for s in syms if s.kind in {"class", "interface"}]
        for cls in class_nodes:
            cls_header = _header_chunk(clean_lines, cls.line_start, cls.line_end)
            feign_m = _FEIGN_CLIENT_RE.search(cls_header)
            is_feign = feign_m is not None
            is_ctrl = (not is_feign) and bool(_SPRING_CTRL_RE.search(cls_header))

            cls_prefix = ""
            if is_feign:
                cls_prefix = _extract_attr_str(
                    feign_m.group("args"), "path", allow_positional=False
                )
                if not cls_prefix:
                    req_m = _SPRING_REQ_MAP_RE.search(cls_header)
                    if req_m:
                        cls_prefix = _extract_attr_str(req_m.group("args"), "value", "path")
                service_name = _extract_attr_str(feign_m.group("args"), "name", "value")
            else:
                service_name = ""
                req_m = _SPRING_REQ_MAP_RE.search(cls_header)
                if req_m:
                    cls_prefix = _extract_attr_str(req_m.group("args"), "value", "path")

            class_mids = [
                mid
                for mlist in graph.methods_by_class.get(cls.symbol_id, {}).values()
                for mid in mlist
                if mid in graph.symbols
            ]
            if not class_mids:
                class_mids = [
                    s.symbol_id
                    for s in syms
                    if s.kind in {"method", "function"}
                    and s.parent_name == cls.name
                    and cls.line_start <= s.line_start <= cls.line_end
                ]

            for mid in class_mids:
                msym = graph.symbols[mid]
                m_header = _header_chunk(clean_lines, msym.line_start, msym.line_end)
                route = _extract_spring_route(m_header)
                if route is None:
                    continue
                http_method, sub_path = route
                full_path = _join_http_path(cls_prefix, sub_path)
                canon_path = _canonicalize_route_path(full_path)
                if canon_path == "/" and not sub_path and not cls_prefix:
                    continue

                if is_feign:
                    feign_methods.append(
                        {
                            "symbol_id": mid,
                            "class_name": cls.name,
                            "method_name": msym.name,
                            "service_name": service_name,
                            "http_method": http_method,
                            "full_path": full_path,
                            "canon_path": canon_path,
                            "file_path": rel,
                            "line": msym.line_start,
                        }
                    )
                    feign_type_methods[cls.name][msym.name] = mid
                elif is_ctrl and not msym.is_declaration:
                    providers_by_path[canon_path].append(
                        {
                            "symbol_id": mid,
                            "class_name": cls.name,
                            "method_name": msym.name,
                            "http_method": http_method,
                            "full_path": full_path,
                            "file_path": rel,
                            "line": msym.line_start,
                        }
                    )

    if not feign_methods or not providers_by_path:
        return 0

    # Ensure callers invoking injected FeignClient fields have an edge to the Feign interface method.
    if feign_type_methods:
        feign_type_names = set(feign_type_methods)
        field_decl_re = re.compile(
            r"\b(?:"
            + "|".join(re.escape(t) for t in sorted(feign_type_names))
            + r")\s+([A-Za-z_][A-Za-z0-9_]*)\s*[;,=)]"
        )
        for _rel, syms, _lines, clean_source in jvm_files:
            clean_lines = clean_source.splitlines()
            for cls in syms:
                if cls.kind not in {"class", "interface"} or cls.name in feign_type_names:
                    continue
                cls_body = "\n".join(
                    clean_lines[max(0, cls.line_start - 1) : min(len(clean_lines), cls.line_end)]
                )
                field_to_feign: dict[str, str] = {}
                for tname in feign_type_names:
                    for fm in re.finditer(
                        rf"\b{re.escape(tname)}\s+([A-Za-z_][A-Za-z0-9_]*)\s*[;,=)]",
                        cls_body,
                    ):
                        field_to_feign[fm.group(1)] = tname
                if not field_to_feign and not field_decl_re.search(cls_body):
                    continue
                for mlist in graph.methods_by_class.get(cls.symbol_id, {}).values():
                    for caller_id in mlist:
                        csym = graph.symbols[caller_id]
                        if csym.is_declaration:
                            continue
                        m_body = "\n".join(
                            clean_lines[
                                max(0, csym.line_start - 1) : min(len(clean_lines), csym.line_end)
                            ]
                        )
                        for fname, tname in field_to_feign.items():
                            for cm in re.finditer(
                                rf"\b{re.escape(fname)}\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                                m_body,
                            ):
                                target_mid = feign_type_methods[tname].get(cm.group(1))
                                if target_mid and target_mid != caller_id:
                                    call_line = csym.line_start + m_body.count("\n", 0, cm.start())
                                    _add_edge(
                                        graph,
                                        caller_id,
                                        target_mid,
                                        "di_binding",
                                        call_line,
                                        confidence=0.9,
                                        detail=f"feign_client:{tname}.{cm.group(1)}",
                                    )

    edges_added = 0
    for fitem in feign_methods:
        if edges_added >= MAX_EDGES_PER_FAMILY:
            break
        candidates = [
            p
            for p in providers_by_path.get(fitem["canon_path"], ())
            if p["symbol_id"] != fitem["symbol_id"]
            and (
                fitem["http_method"] == "ANY"
                or p["http_method"] == "ANY"
                or fitem["http_method"] == p["http_method"]
            )
            and (fitem["canon_path"] != "/" or fitem["method_name"] == p["method_name"])
        ]
        if not candidates:
            continue
        svc_tokens = [
            tok for tok in re.split(r"[-_./]+", fitem["service_name"].lower()) if len(tok) >= 3
        ]

        def _prov_score(
            prov: dict[str, Any], tokens: list[str] = svc_tokens
        ) -> tuple[int, str, int]:
            hay = f"{prov['file_path']} {prov['class_name']}".lower()
            svc_match = 0 if (tokens and any(tok in hay for tok in tokens)) else 1
            return (svc_match, prov["file_path"], prov["line"])

        candidates.sort(key=_prov_score)
        for prov in candidates[:max_impls]:
            if edges_added >= MAX_EDGES_PER_FAMILY:
                break
            detail = f"feign:{fitem['http_method']} {fitem['full_path']}"
            if fitem["service_name"]:
                detail += f" [{fitem['service_name']}]"
            if _add_edge(
                graph,
                fitem["symbol_id"],
                prov["symbol_id"],
                "rpc_call",
                fitem["line"],
                confidence=0.9,
                detail=detail,
            ):
                edges_added += 1
            _record_metadata(
                graph,
                "cross_service_bridges",
                {
                    "family": "spring_feign",
                    "protocol": "http_rpc",
                    "service": fitem["service_name"],
                    "route": f"{fitem['http_method']} {fitem['full_path']}",
                    "src_file": fitem["file_path"],
                    "src_symbol": graph.symbols[fitem["symbol_id"]].qualified_name,
                    "dst_file": prov["file_path"],
                    "dst_symbol": graph.symbols[prov["symbol_id"]].qualified_name,
                    "line": fitem["line"],
                },
            )
    return edges_added


# =====================================================================
# Family 2: Apache Dubbo
# =====================================================================


def _apply_dubbo_bridges(
    graph: Any,
    jvm_files: list[tuple[str, list[Any], list[str], str]],
    *,
    max_impls: int,
) -> int:
    """Link Apache Dubbo ``@DubboReference``/``@Reference`` consumers to ``@DubboService``/``@Service`` providers."""
    providers_by_iface: dict[str, list[dict[str, Any]]] = defaultdict(list)
    consumers: list[dict[str, Any]] = []

    for rel, syms, _lines, clean_source in jvm_files:
        clean_lines = clean_source.splitlines()
        has_dubbo_import = bool(_DUBBO_IMPORT_RE.search(clean_source))
        for cls in syms:
            if cls.kind not in {"class", "interface"}:
                continue
            cls_header = _header_chunk(clean_lines, cls.line_start, cls.line_end)
            svc_m = _DUBBO_SERVICE_RE.search(cls_header)
            if svc_m and cls.kind == "class":
                ann_name = svc_m.group("ann")
                args = svc_m.group("args") or ""
                has_dubbo_attrs = bool(
                    re.search(r"\b(?:interfaceClass|version|group|protocol)\s*=", args)
                )
                if ann_name == "DubboService" or has_dubbo_import or has_dubbo_attrs:
                    ifaces: list[str] = []
                    ic_m = re.search(r"\binterfaceClass\s*=\s*([A-Z][A-Za-z0-9_]*)\.class", args)
                    if ic_m:
                        ifaces.append(ic_m.group(1))
                    impl_m = _JAVA_IMPLEMENTS_RE.search(cls_header)
                    if impl_m:
                        for raw_iface in impl_m.group(1).split(","):
                            cleaned = re.sub(r"<[^>]*>", "", raw_iface).strip().rsplit(".", 1)[-1]
                            if cleaned and cleaned not in ifaces and cleaned != "Serializable":
                                ifaces.append(cleaned)
                    version = _extract_attr_str(args, "version", allow_positional=False)
                    group = _extract_attr_str(args, "group", allow_positional=False)
                    for iface in ifaces:
                        providers_by_iface[iface].append(
                            {
                                "class_id": cls.symbol_id,
                                "class_name": cls.name,
                                "file_path": rel,
                                "version": version,
                                "group": group,
                            }
                        )

            cls_body = "\n".join(
                clean_lines[max(0, cls.line_start - 1) : min(len(clean_lines), cls.line_end)]
            )
            for ref_m in _DUBBO_REF_RE.finditer(cls_body):
                ann_name = ref_m.group("ann")
                args = ref_m.group("args") or ""
                has_dubbo_attrs = bool(
                    re.search(r"\b(?:interfaceClass|version|group|check|url)\s*=", args)
                )
                if ann_name == "Reference" and not (has_dubbo_import or has_dubbo_attrs):
                    # Defer check: allow legacy @Reference only if matching Dubbo provider exists later.
                    needs_provider_confirm = True
                else:
                    needs_provider_confirm = False
                ic_m = re.search(r"\binterfaceClass\s*=\s*([A-Z][A-Za-z0-9_]*)\.class", args)
                iface_type = ic_m.group(1) if ic_m else ref_m.group("type")
                consumers.append(
                    {
                        "class_id": cls.symbol_id,
                        "class_name": cls.name,
                        "file_path": rel,
                        "field_name": ref_m.group("field"),
                        "iface_type": iface_type,
                        "version": _extract_attr_str(args, "version", allow_positional=False),
                        "group": _extract_attr_str(args, "group", allow_positional=False),
                        "needs_provider_confirm": needs_provider_confirm,
                        "clean_lines": clean_lines,
                    }
                )

    if not providers_by_iface or not consumers:
        return 0

    edges_added = 0
    for cons in consumers:
        if edges_added >= MAX_EDGES_PER_FAMILY:
            break
        providers = providers_by_iface.get(cons["iface_type"], ())
        if not providers:
            continue
        compatible: list[dict[str, Any]] = []
        for prov in providers:
            if prov["class_id"] == cons["class_id"]:
                continue
            if cons["version"] and prov["version"] and cons["version"] != prov["version"]:
                continue
            if cons["group"] and prov["group"] and cons["group"] != prov["group"]:
                continue
            compatible.append(prov)
        if not compatible:
            continue

        clean_lines = cons["clean_lines"]
        field_name = cons["field_name"]
        call_re = re.compile(rf"\b{re.escape(field_name)}\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        for mlist in graph.methods_by_class.get(cons["class_id"], {}).values():
            for caller_id in mlist:
                csym = graph.symbols[caller_id]
                if csym.is_declaration:
                    continue
                m_body = "\n".join(
                    clean_lines[max(0, csym.line_start - 1) : min(len(clean_lines), csym.line_end)]
                )
                for cm in call_re.finditer(m_body):
                    if edges_added >= MAX_EDGES_PER_FAMILY:
                        break
                    mname = cm.group(1)
                    call_line = csym.line_start + m_body.count("\n", 0, cm.start())
                    for prov in compatible[:max_impls]:
                        for prov_mid in graph.methods_by_class.get(prov["class_id"], {}).get(
                            mname, ()
                        ):
                            psym = graph.symbols[prov_mid]
                            if psym.is_declaration or prov_mid == caller_id:
                                continue
                            detail = f"dubbo:{cons['iface_type']}.{mname}"
                            if prov["version"]:
                                detail += f"@{prov['version']}"
                            if _add_edge(
                                graph,
                                caller_id,
                                prov_mid,
                                "rpc_call",
                                call_line,
                                confidence=0.92,
                                detail=detail,
                                upgrade_direct=True,
                            ):
                                edges_added += 1
                            _record_metadata(
                                graph,
                                "cross_service_bridges",
                                {
                                    "family": "apache_dubbo",
                                    "protocol": "dubbo_rpc",
                                    "interface": cons["iface_type"],
                                    "method": mname,
                                    "version": prov["version"],
                                    "src_file": cons["file_path"],
                                    "src_symbol": csym.qualified_name,
                                    "dst_file": prov["file_path"],
                                    "dst_symbol": psym.qualified_name,
                                    "line": call_line,
                                },
                            )
    return edges_added


# =====================================================================
# Family 3: gRPC (.proto -> Go / Java / Python clients & server handlers)
# =====================================================================


def parse_proto_services(
    repo_root: Path,
    *,
    max_files: int = MAX_PROTO_FILES,
) -> list[dict[str, Any]]:
    """Deterministically parse ``.proto`` ``service`` and ``rpc`` definitions under ``repo_root``."""
    proto_defs: list[dict[str, Any]] = []
    proto_count = 0
    for rel, fpath in _walk_repo_files(repo_root, max_files=MAX_WALK_FILES, skip_tests=True):
        if not rel.lower().endswith(".proto"):
            continue
        proto_count += 1
        if proto_count > max_files:
            break
        raw = _read_bounded_text(fpath)
        if not raw:
            continue
        clean = strip_comments_preserve_lines(raw, style="c")
        pkg_m = _PROTO_PACKAGE_RE.search(clean)
        pkg_name = pkg_m.group(1) if pkg_m else ""
        for svc_m in _PROTO_SERVICE_RE.finditer(clean):
            svc_name = svc_m.group(1)
            open_idx = svc_m.end() - 1
            body, _close = _extract_balanced_block(clean, open_idx, "{", "}")
            body_start_line = clean.count("\n", 0, open_idx) + 1
            rpcs: list[dict[str, Any]] = []
            for rpc_m in _PROTO_RPC_RE.finditer(body):
                rpc_line = body_start_line + body.count("\n", 0, rpc_m.start())
                rpcs.append(
                    {
                        "name": rpc_m.group(1),
                        "request_type": rpc_m.group(2),
                        "response_type": rpc_m.group(3),
                        "line": rpc_line,
                    }
                )
            if rpcs:
                proto_defs.append(
                    {
                        "file_path": rel,
                        "package": pkg_name,
                        "service": svc_name,
                        "rpcs": rpcs,
                    }
                )
    return proto_defs


def _apply_grpc_proto_bridges(
    graph: Any,
    *,
    repo_root: Path,
    clean_by_file: dict[str, tuple[str, list[Any], str]],
    max_impls: int,
) -> int:
    """Link Go/Java/Python gRPC clients to server handlers via ``.proto`` service/rpc schemas."""
    proto_defs = parse_proto_services(repo_root)
    if not proto_defs:
        return 0

    # Map service_name -> {rpc_name: proto_rel_path}
    rpc_catalog: dict[str, dict[str, str]] = defaultdict(dict)
    for pdef in proto_defs:
        svc = pdef["service"]
        for rpc in pdef["rpcs"]:
            rpc_catalog[svc].setdefault(rpc["name"], pdef["file_path"])

    service_names = sorted(rpc_catalog)
    servers_by_rpc: dict[tuple[str, str], list[str]] = defaultdict(list)

    # Pre-collect Go Register<Service>Server(srv, &Impl{}) bindings across files.
    go_registered_structs: dict[str, set[str]] = defaultdict(set)
    for _rel, (lang, _syms, clean_src) in clean_by_file.items():
        if lang != "go":
            continue
        for svc in service_names:
            for reg_m in re.finditer(
                rf"\bRegister{re.escape(svc)}Server\s*\([^,]+,\s*&?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)",
                clean_src,
            ):
                go_registered_structs[svc].add(reg_m.group(1))

    # Pass 1: Locate server handler methods across Go, Java/Kotlin, and Python.
    for _rel, (lang, syms, clean_src) in clean_by_file.items():
        clean_lines = clean_src.splitlines()
        if lang == "go":
            for sym in syms:
                if sym.kind != "struct":
                    continue
                struct_body = "\n".join(
                    clean_lines[max(0, sym.line_start - 1) : min(len(clean_lines), sym.line_end)]
                )
                for svc in service_names:
                    matches_svc = (
                        bool(
                            re.search(
                                rf"\b(?:Unimplemented|Unsafe){re.escape(svc)}Server\b",
                                struct_body,
                            )
                        )
                        or sym.name in go_registered_structs.get(svc, ())
                        or (
                            svc.lower() in sym.name.lower()
                            and "server" in sym.name.lower()
                            and "grpc" in clean_src.lower()
                        )
                    )
                    if not matches_svc:
                        continue
                    for rpc_name in rpc_catalog[svc]:
                        for mid in graph.methods_by_class.get(sym.symbol_id, {}).get(rpc_name, ()):
                            msym = graph.symbols[mid]
                            if (
                                not msym.is_declaration
                                and mid not in servers_by_rpc[(svc, rpc_name)]
                            ):
                                servers_by_rpc[(svc, rpc_name)].append(mid)
                                msym.is_entrypoint = True

        elif lang in {"java", "kotlin"}:
            for sym in syms:
                if sym.kind != "class":
                    continue
                hdr = _header_chunk(clean_lines, sym.line_start, sym.line_end)
                for svc in service_names:
                    if not re.search(rf"\b{re.escape(svc)}ImplBase\b", hdr):
                        continue
                    for rpc_name in rpc_catalog[svc]:
                        java_names = {_lowercase_first(rpc_name), rpc_name}
                        for candidate_name in java_names:
                            for mid in graph.methods_by_class.get(sym.symbol_id, {}).get(
                                candidate_name, ()
                            ):
                                msym = graph.symbols[mid]
                                if (
                                    not msym.is_declaration
                                    and mid not in servers_by_rpc[(svc, rpc_name)]
                                ):
                                    servers_by_rpc[(svc, rpc_name)].append(mid)
                                    msym.is_entrypoint = True

        elif lang == "python":
            py_registered_servicer_classes: dict[str, set[str]] = defaultdict(set)
            for svc in service_names:
                for reg_m in re.finditer(
                    rf"\badd_{re.escape(svc)}Servicer_to_server\s*\(\s*([A-Za-z_]\w*)\s*\(",
                    clean_src,
                ):
                    py_registered_servicer_classes[svc].add(reg_m.group(1))
            for sym in syms:
                if sym.kind != "class":
                    continue
                hdr = _header_chunk(clean_lines, sym.line_start, sym.line_end)
                for svc in service_names:
                    is_servicer = bool(re.search(rf"\b{re.escape(svc)}Servicer\b", hdr)) or (
                        sym.name in py_registered_servicer_classes.get(svc, ())
                    )
                    if not is_servicer:
                        continue
                    for rpc_name in rpc_catalog[svc]:
                        py_names = {rpc_name, _camel_to_snake(rpc_name)}
                        for candidate_name in py_names:
                            for mid in graph.methods_by_class.get(sym.symbol_id, {}).get(
                                candidate_name, ()
                            ):
                                msym = graph.symbols[mid]
                                if (
                                    not msym.is_declaration
                                    and mid not in servers_by_rpc[(svc, rpc_name)]
                                ):
                                    servers_by_rpc[(svc, rpc_name)].append(mid)
                                    msym.is_entrypoint = True

    if not servers_by_rpc:
        return 0

    # Pass 2: Locate client call sites across Go, Java/Kotlin, and Python and wire rpc_call edges.
    edges_added = 0
    for rel, (lang, syms, clean_src) in clean_by_file.items():
        if edges_added >= MAX_EDGES_PER_FAMILY:
            break
        if lang not in {"go", "java", "kotlin", "python"}:
            continue
        clean_lines = clean_src.splitlines()

        for svc in service_names:
            rpcs = rpc_catalog[svc]
            if not any((svc, r) in servers_by_rpc for r in rpcs):
                continue

            client_vars: set[str] = set()
            direct_chain_patterns: list[re.Pattern[str]] = []

            if lang == "go":
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s*:?=\s*(?:[A-Za-z_]\w*\.)?New{re.escape(svc)}Client\s*\(",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s+\*?(?:[A-Za-z_]\w*\.)?{re.escape(svc)}Client\b",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for rpc_name in rpcs:
                    direct_chain_patterns.append(
                        re.compile(
                            rf"\bNew{re.escape(svc)}Client\s*\([^)]*\)\s*\.\s*({re.escape(rpc_name)})\s*\("
                        )
                    )

            elif lang in {"java", "kotlin"}:
                for m in re.finditer(
                    rf"\b{re.escape(svc)}(?:Blocking|Future)?Stub\s+([A-Za-z_]\w*)\b",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s*=\s*{re.escape(svc)}Grpc\.new(?:Blocking|Future)?Stub\s*\(",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for rpc_name in rpcs:
                    j_alt = f"{re.escape(_lowercase_first(rpc_name))}|{re.escape(rpc_name)}"
                    direct_chain_patterns.append(
                        re.compile(
                            rf"\b{re.escape(svc)}Grpc\.new(?:Blocking|Future)?Stub\s*\([^)]*\)\s*\.\s*({j_alt})\s*\("
                        )
                    )

            elif lang == "python":
                for m in re.finditer(
                    rf"\b(?:self\.)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:[A-Za-z_][\w.]*\.)?{re.escape(svc)}Stub\s*\(",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s*:\s*(?:[A-Za-z_][\w.]*\.)?{re.escape(svc)}Stub\b",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for rpc_name in rpcs:
                    direct_chain_patterns.append(
                        re.compile(
                            rf"\b{re.escape(svc)}Stub\s*\([^)]*\)\s*\.\s*({re.escape(rpc_name)})\s*\("
                        )
                    )

            if not client_vars and not direct_chain_patterns:
                continue

            for sym in syms:
                if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
                    continue
                body = "\n".join(
                    clean_lines[max(0, sym.line_start - 1) : min(len(clean_lines), sym.line_end)]
                )
                if not body.strip():
                    continue
                for rpc_name, proto_rel in rpcs.items():
                    dst_ids = servers_by_rpc.get((svc, rpc_name), ())
                    if not dst_ids:
                        continue
                    call_names = (
                        {_lowercase_first(rpc_name), rpc_name}
                        if lang in {"java", "kotlin"}
                        else {rpc_name}
                    )
                    matched_line: int | None = None
                    if client_vars:
                        vars_pat = "|".join(re.escape(v) for v in sorted(client_vars))
                        meth_pat = "|".join(re.escape(n) for n in sorted(call_names))
                        cm = re.search(
                            rf"\b(?:self\.|this\.)?(?:{vars_pat})\s*\.\s*(?:{meth_pat})\s*\(",
                            body,
                        )
                        if cm:
                            matched_line = sym.line_start + body.count("\n", 0, cm.start())
                    if matched_line is None:
                        for pat in direct_chain_patterns:
                            dm = pat.search(body)
                            if dm and dm.group(1) in call_names:
                                matched_line = sym.line_start + body.count("\n", 0, dm.start())
                                break
                    if matched_line is None:
                        continue
                    for dst_id in dst_ids[:max_impls]:
                        if dst_id == sym.symbol_id or edges_added >= MAX_EDGES_PER_FAMILY:
                            continue
                        detail = f"grpc:{svc}.{rpc_name} ({proto_rel})"
                        if _add_edge(
                            graph,
                            sym.symbol_id,
                            dst_id,
                            "rpc_call",
                            matched_line,
                            confidence=0.92,
                            detail=detail,
                        ):
                            edges_added += 1
                        _record_metadata(
                            graph,
                            "cross_service_bridges",
                            {
                                "family": "grpc",
                                "protocol": "grpc",
                                "proto_file": proto_rel,
                                "service": svc,
                                "rpc": rpc_name,
                                "src_file": rel,
                                "src_symbol": sym.qualified_name,
                                "dst_file": graph.symbols[dst_id].file_path,
                                "dst_symbol": graph.symbols[dst_id].qualified_name,
                                "line": matched_line,
                            },
                        )
    return edges_added


# =====================================================================
# Family 4: Kafka / RabbitMQ
# =====================================================================


def _extract_file_consts(lang: str, clean_src: str) -> dict[str, str]:
    consts: dict[str, str] = {}
    if lang in {"java", "kotlin"}:
        for name, val in _JAVA_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    elif lang == "python":
        for name, val in _PY_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    elif lang == "go":
        for name, val in _GO_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    elif lang in {"javascript", "typescript"}:
        for name, val in _JS_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    return consts


def _apply_mq_bridges(
    graph: Any,
    clean_by_file: dict[str, tuple[str, list[Any], str]],
    *,
    max_impls: int,
) -> int:
    """Link Kafka and RabbitMQ producers to matching consumer handlers by topic/queue."""
    kafka_producers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    kafka_consumers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    rabbit_producers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    rabbit_consumers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)

    for rel, (lang, syms, clean_src) in clean_by_file.items():
        clean_lines = clean_src.splitlines()
        consts = _extract_file_consts(lang, clean_src)
        low_src = clean_src.lower()
        has_kafka_hint = "kafka" in low_src or "producerrecord" in low_src or "sarama" in low_src
        has_rabbit_hint = (
            "rabbit" in low_src
            or "amqp" in low_src
            or "pika" in low_src
            or "basic_publish" in low_src
            or "basic_consume" in low_src
            or "basicpublish" in low_src
        )

        # Collect declared KafkaTemplate / RabbitTemplate / AmqpTemplate variable names in file.
        kafka_vars: set[str] = set()
        rabbit_vars: set[str] = set()
        if lang in {"java", "kotlin"}:
            for vm in re.finditer(
                r"\b(?:KafkaTemplate|KafkaProducer|StreamBridge)(?:<[^>]*>)?\s+([A-Za-z_]\w*)\b",
                clean_src,
            ):
                kafka_vars.add(vm.group(1))
            for vm in re.finditer(
                r"\b(?:RabbitTemplate|AmqpTemplate)(?:<[^>]*>)?\s+([A-Za-z_]\w*)\b",
                clean_src,
            ):
                rabbit_vars.add(vm.group(1))

        # Pass A: Annotation-based consumers (Java/Kotlin @KafkaListener / @RabbitListener)
        if lang in {"java", "kotlin"}:
            for sym in syms:
                if sym.kind not in {"method", "function"} or sym.is_declaration:
                    continue
                hdr = _header_chunk(clean_lines, sym.line_start, sym.line_end)
                for km in _KAFKA_LISTENER_RE.finditer(hdr):
                    for topic in _extract_attr_list(
                        km.group("args"), "topics", "value", consts=consts
                    ):
                        kafka_consumers[topic].append((sym.symbol_id, rel, sym.line_start))
                for rm in _RABBIT_LISTENER_RE.finditer(hdr):
                    rargs = rm.group("args") or ""
                    queues = _extract_attr_list(rargs, "queues", "value", consts=consts)
                    for qm in re.finditer(r"@Queue\s*\(([^)]*)\)", rargs):
                        for q in _extract_attr_list(qm.group(1), "value", "name", consts=consts):
                            if q not in queues:
                                queues.append(q)
                    for key_val in _extract_attr_list(rargs, "key", consts=consts):
                        if key_val not in queues:
                            queues.append(key_val)
                    for q in queues:
                        rabbit_consumers[q].append((sym.symbol_id, rel, sym.line_start))

        # Pass B: Function/method bodies for producers and programmatic consumers.
        for sym in syms:
            if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
                continue
            body = "\n".join(
                clean_lines[max(0, sym.line_start - 1) : min(len(clean_lines), sym.line_end)]
            )
            if not body.strip():
                continue

            # --- Kafka producers ---
            if lang in {"java", "kotlin"}:
                for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\.\s*send\s*\(",
                    body,
                ):
                    recv = m.group(1)
                    if recv not in kafka_vars and not re.search(r"kafka|streambridge", recv, re.I):
                        continue
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    if args:
                        topic = _resolve_string_expr(args[0], consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bnew\s+ProducerRecord(?:<[^>]*>)?\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    if args:
                        topic = _resolve_string_expr(args[0], consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))

            elif lang == "python":
                for m in re.finditer(
                    r"\b(?:self\.)?([A-Za-z_]\w*)\s*\.\s*(send|produce)\s*\(",
                    body,
                ):
                    recv = m.group(1)
                    meth = m.group(2)
                    low_recv = recv.lower()
                    if low_recv in _NON_MQ_SEND_RECEIVERS:
                        continue
                    is_kafka_recv = (
                        "kafka" in low_recv
                        or (
                            "producer" in low_recv
                            and (has_kafka_hint or meth in {"send", "produce"})
                        )
                        or (meth == "produce" and has_kafka_hint)
                    )
                    if not is_kafka_recv:
                        continue
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    if args:
                        topic_expr = args[0]
                        if "=" in topic_expr:
                            kw_m = re.match(r"topic\s*=\s*(.+)$", topic_expr.strip())
                            topic_expr = kw_m.group(1) if kw_m else ""
                        topic = _resolve_string_expr(topic_expr, consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))
                # Python Kafka consumers
                if has_kafka_hint:
                    for m in re.finditer(r"\b(?:AIO)?KafkaConsumer\s*\(", body):
                        args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                        args = _split_top_level_args(args_txt)
                        if args and "=" not in args[0]:
                            topic = _resolve_string_expr(args[0], consts)
                            if topic:
                                ln = sym.line_start + body.count("\n", 0, m.start())
                                kafka_consumers[topic].append((sym.symbol_id, rel, ln))
                    for m in re.finditer(r"\b[A-Za-z_]\w*\.subscribe\s*\(", body):
                        args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                        for topic in _extract_attr_list(args_txt, "topics", consts=consts):
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_consumers[topic].append((sym.symbol_id, rel, ln))

            elif lang == "go" and has_kafka_hint:
                for m in re.finditer(
                    r"""\b(?:kafka\.Message|sarama\.ProducerMessage)\s*\{[^}]*\bTopic\s*:\s*([^,\n}]+)""",
                    body,
                    re.S,
                ):
                    topic = _resolve_string_expr(m.group(1), consts)
                    if topic:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        kafka_producers[topic].append((sym.symbol_id, rel, ln))
                for m in re.finditer(
                    r"""\bkafka\.ReaderConfig\s*\{[^}]*\bTopic\s*:\s*([^,\n}]+)""",
                    body,
                    re.S,
                ):
                    topic = _resolve_string_expr(m.group(1), consts)
                    if topic:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        kafka_consumers[topic].append((sym.symbol_id, rel, ln))

            elif lang in {"javascript", "typescript"} and has_kafka_hint:
                for m in re.finditer(r"\b[A-Za-z_$][\w$]*\.send\s*\(\s*\{([^}]+)\}", body, re.S):
                    tm = re.search(r"""\btopic\s*:\s*([^,\n}]+)""", m.group(1))
                    if tm:
                        topic = _resolve_string_expr(tm.group(1), consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))
                for m in re.finditer(
                    r"\b[A-Za-z_$][\w$]*\.subscribe\s*\(\s*\{([^}]+)\}", body, re.S
                ):
                    tm = re.search(r"""\btopic\s*:\s*([^,\n}]+)""", m.group(1))
                    if tm:
                        topic = _resolve_string_expr(tm.group(1), consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_consumers[topic].append((sym.symbol_id, rel, ln))

            # --- RabbitMQ producers & consumers ---
            if lang == "python":
                for m in re.finditer(r"\bbasic_publish\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    rk = ""
                    for arg in args:
                        rk_m = re.match(r"routing_key\s*=\s*(.+)$", arg.strip())
                        if rk_m:
                            rk = _resolve_string_expr(rk_m.group(1), consts)
                            break
                    if not rk and len(args) >= 2 and "=" not in args[1]:
                        rk = _resolve_string_expr(args[1], consts)
                    if rk:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        rabbit_producers[rk].append((sym.symbol_id, rel, ln))

                for m in re.finditer(r"\bbasic_consume\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    q_name = ""
                    cb_name = ""
                    for idx_a, arg in enumerate(args):
                        s_arg = arg.strip()
                        if q_m := re.match(r"queue\s*=\s*(.+)$", s_arg):
                            q_name = _resolve_string_expr(q_m.group(1), consts)
                        elif cb_m := re.match(
                            r"on_message_callback\s*=\s*([A-Za-z_][\w.]*)$", s_arg
                        ):
                            cb_name = cb_m.group(1).rsplit(".", 1)[-1]
                        elif idx_a == 0 and "=" not in s_arg and not q_name:
                            q_name = _resolve_string_expr(s_arg, consts)
                        elif idx_a == 1 and "=" not in s_arg and not cb_name:
                            if re.match(r"^[A-Za-z_][\w.]*$", s_arg):
                                cb_name = s_arg.rsplit(".", 1)[-1]
                    if q_name:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        target_sid = None
                        if cb_name:
                            finder = getattr(graph, "_find_preferred_symbol", None)
                            if callable(finder):
                                target_sid = finder(rel, cb_name)
                        rabbit_consumers[q_name].append((target_sid or sym.symbol_id, rel, ln))

            elif lang in {"java", "kotlin"}:
                for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\.\s*(?:convertAndSend|send)\s*\(",
                    body,
                ):
                    recv = m.group(1)
                    if recv not in rabbit_vars and not re.search(r"rabbit|amqp", recv, re.I):
                        continue
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    ln = sym.line_start + body.count("\n", 0, m.start())
                    keys: list[str] = []
                    if len(args) >= 3:
                        rk = _resolve_string_expr(args[1], consts)
                        if rk:
                            keys.append(rk)
                    if args:
                        first_q = _resolve_string_expr(args[0], consts)
                        if first_q and first_q not in keys:
                            keys.append(first_q)
                    for qk in keys:
                        rabbit_producers[qk].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bbasicPublish\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    if len(args) >= 2:
                        rk = _resolve_string_expr(args[1], consts)
                        if rk:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_producers[rk].append((sym.symbol_id, rel, ln))

            elif lang == "go" and has_rabbit_hint:
                for m in re.finditer(r"\bPublish(?:WithContext)?\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    rk_idx = 2 if "WithContext" in m.group(0) else 1
                    if len(args) > rk_idx:
                        rk = _resolve_string_expr(args[rk_idx], consts)
                        if rk:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_producers[rk].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bConsume\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    if args:
                        q_name = _resolve_string_expr(args[0], consts)
                        if q_name:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_consumers[q_name].append((sym.symbol_id, rel, ln))

            elif lang in {"javascript", "typescript"} and has_rabbit_hint:
                for m in re.finditer(r"\bsendToQueue\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    if args:
                        q_name = _resolve_string_expr(args[0], consts)
                        if q_name:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_producers[q_name].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bconsume\s*\(", body):
                    args_txt, _ = _extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = _split_top_level_args(args_txt)
                    if args:
                        q_name = _resolve_string_expr(args[0], consts)
                        if q_name:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            target_sid = None
                            if len(args) >= 2 and re.match(r"^[A-Za-z_$][\w$]*$", args[1].strip()):
                                finder = getattr(graph, "_find_preferred_symbol", None)
                                if callable(finder):
                                    target_sid = finder(rel, args[1].strip())
                            rabbit_consumers[q_name].append((target_sid or sym.symbol_id, rel, ln))

    edges_added = 0

    def _wire_broker(
        broker: str,
        producers: dict[str, list[tuple[str, str, int]]],
        consumers: dict[str, list[tuple[str, str, int]]],
    ) -> None:
        nonlocal edges_added
        for channel_name in sorted(producers):
            subs = consumers.get(channel_name)
            if not subs:
                continue
            for src_id, src_file, src_line in producers[channel_name]:
                for dst_id, dst_file, _dst_line in subs[:max_impls]:
                    if src_id == dst_id or edges_added >= MAX_EDGES_PER_FAMILY:
                        continue
                    if _add_edge(
                        graph,
                        src_id,
                        dst_id,
                        "message_queue",
                        src_line,
                        confidence=0.88,
                        detail=f"{broker}:{channel_name}",
                    ):
                        edges_added += 1
                    _record_metadata(
                        graph,
                        "cross_service_bridges",
                        {
                            "family": broker,
                            "protocol": "message_queue",
                            "channel": channel_name,
                            "src_file": src_file,
                            "src_symbol": graph.symbols[src_id].qualified_name,
                            "dst_file": dst_file,
                            "dst_symbol": graph.symbols[dst_id].qualified_name,
                            "line": src_line,
                        },
                    )

    _wire_broker("kafka", kafka_producers, kafka_consumers)
    _wire_broker("rabbitmq", rabbit_producers, rabbit_consumers)
    return edges_added


# =====================================================================
# Family 5: Docker Compose / Kubernetes Manifests
# =====================================================================


def _extract_exposed_compose_port(line_text: str) -> int | None:
    """Parse a Docker Compose short-form ``ports:`` list item; return sensitive exposed port or None."""
    m = re.match(r"""^\s*-\s*["']?([^"'\s#]+)["']?\s*$""", line_text)
    if not m:
        return None
    spec = m.group(1).strip()
    spec = re.sub(r"/(?:tcp|udp|sctp)$", "", spec, flags=re.I)

    # Check IPv6 bracket notation: [::1]:6379:6379 or [::]:6379:6379
    host_ip = ""
    rest = spec
    if spec.startswith("["):
        end_br = spec.find("]")
        if end_br > 0:
            host_ip = spec[: end_br + 1].lower()
            rest = spec[end_br + 1 :].lstrip(":")
    else:
        parts = spec.split(":")
        if len(parts) == 3:
            host_ip = parts[0].lower()
            rest = ":".join(parts[1:])
        elif len(parts) == 2 and not parts[0].isdigit():
            # e.g. 127.0.0.1:6379 or 0.0.0.0:6379
            host_ip = parts[0].lower()
            rest = parts[1]

    if host_ip in _LOOPBACK_HOSTS:
        return None

    port_nums: list[int] = []
    for token in rest.split(":"):
        base_tok = token.split("-", 1)[0].strip()
        if base_tok.isdigit():
            port_nums.append(int(base_tok))
    for p in port_nums:
        if p in _SENSITIVE_INTERNAL_PORTS:
            return p
    return None


def _scan_compose_manifest(
    rel: str, raw_lines: list[str], clean_lines: list[str]
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    in_ports = False
    ports_indent = -1
    long_host_ip = ""
    long_port: int | None = None
    long_port_line = 0

    def _flush_long_port() -> None:
        nonlocal long_host_ip, long_port, long_port_line
        if (
            long_port is not None
            and long_port in _SENSITIVE_INTERNAL_PORTS
            and long_host_ip.lower() not in _LOOPBACK_HOSTS
        ):
            findings.append(
                {
                    "rule_id": "infra-exposed-sensitive-port",
                    "family": "docker_compose",
                    "severity": "high",
                    "cwe_id": "CWE-284",
                    "file_path": rel,
                    "line": long_port_line,
                    "title": f"Docker Compose exposes sensitive internal port {long_port}",
                    "snippet": raw_lines[long_port_line - 1].strip()[:160],
                    "detail": f"port={long_port}",
                }
            )
        long_host_ip = ""
        long_port = None
        long_port_line = 0

    for idx, clean in enumerate(clean_lines, 1):
        stripped = clean.strip()
        if not stripped:
            continue
        indent = len(clean) - len(clean.lstrip(" "))

        if in_ports and indent <= ports_indent and not stripped.startswith("-"):
            _flush_long_port()
            in_ports = False

        if re.match(r"^\s*ports\s*:\s*$", clean):
            _flush_long_port()
            in_ports = True
            ports_indent = indent
            continue

        if in_ports:
            if stripped.startswith("-"):
                _flush_long_port()
                short_port = _extract_exposed_compose_port(clean)
                if short_port is not None:
                    findings.append(
                        {
                            "rule_id": "infra-exposed-sensitive-port",
                            "family": "docker_compose",
                            "severity": "high",
                            "cwe_id": "CWE-284",
                            "file_path": rel,
                            "line": idx,
                            "title": f"Docker Compose exposes sensitive internal port {short_port}",
                            "snippet": raw_lines[idx - 1].strip()[:160],
                            "detail": f"port={short_port}",
                        }
                    )
                    continue
            hip_m = re.match(r"""^\s*-?\s*host_ip\s*:\s*["']?([^"'\s]+)["']?\s*$""", clean)
            if hip_m:
                long_host_ip = hip_m.group(1).strip()
            pub_m = re.match(r"""^\s*-?\s*(?:published|target)\s*:\s*["']?(\d+)["']?\s*$""", clean)
            if pub_m:
                cand_port = int(pub_m.group(1))
                if cand_port in _SENSITIVE_INTERNAL_PORTS:
                    long_port = cand_port
                    long_port_line = idx

        if _COMPOSE_PRIV_RE.match(clean):
            findings.append(
                {
                    "rule_id": "infra-privileged-container",
                    "family": "docker_compose",
                    "severity": "critical",
                    "cwe_id": "CWE-250",
                    "file_path": rel,
                    "line": idx,
                    "title": "Docker Compose container runs in privileged mode",
                    "snippet": raw_lines[idx - 1].strip()[:160],
                    "detail": "privileged=true",
                }
            )
        elif _COMPOSE_HOST_NET_RE.match(clean):
            findings.append(
                {
                    "rule_id": "infra-host-network",
                    "family": "docker_compose",
                    "severity": "high",
                    "cwe_id": "CWE-284",
                    "file_path": rel,
                    "line": idx,
                    "title": "Docker Compose service shares host network namespace",
                    "snippet": raw_lines[idx - 1].strip()[:160],
                    "detail": "network_mode=host",
                }
            )

    _flush_long_port()
    return findings


def _scan_k8s_manifest(
    rel: str, raw_lines: list[str], clean_lines: list[str]
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Split into multi-document YAML blocks preserving 1-based line numbers.
    docs: list[list[tuple[int, str, str]]] = []
    cur_doc: list[tuple[int, str, str]] = []
    for idx, (raw, clean) in enumerate(zip(raw_lines, clean_lines, strict=False), 1):
        if re.match(r"^\s*---\s*$", clean):
            if cur_doc:
                docs.append(cur_doc)
                cur_doc = []
            continue
        cur_doc.append((idx, raw, clean))
    if cur_doc:
        docs.append(cur_doc)

    for doc in docs:
        doc_kind = ""
        svc_exposed_type = ""
        for _ln, _raw, clean in doc:
            if not doc_kind:
                km = _K8S_KIND_RE.match(clean)
                if km:
                    doc_kind = km.group(1)
            tm = _K8S_SVC_TYPE_RE.match(clean)
            if tm:
                svc_exposed_type = tm.group(1)

        in_verbs = False
        verbs_indent = -1
        in_role_ref = False
        role_ref_indent = -1

        for ln, raw, clean in doc:
            stripped = clean.strip()
            if not stripped:
                continue
            indent = len(clean) - len(clean.lstrip(" "))

            if in_verbs and indent <= verbs_indent and not stripped.startswith("-"):
                in_verbs = False
            if in_role_ref and indent <= role_ref_indent:
                in_role_ref = False

            if _K8S_PRIV_RE.match(clean):
                findings.append(
                    {
                        "rule_id": "infra-privileged-container",
                        "family": "kubernetes",
                        "severity": "critical",
                        "cwe_id": "CWE-250",
                        "file_path": rel,
                        "line": ln,
                        "title": "Kubernetes container runs in privileged mode",
                        "snippet": raw.strip()[:160],
                        "detail": f"kind={doc_kind or 'Workload'}, privileged=true",
                    }
                )
            elif _K8S_HOST_NET_RE.match(clean):
                findings.append(
                    {
                        "rule_id": "infra-host-network",
                        "family": "kubernetes",
                        "severity": "high",
                        "cwe_id": "CWE-284",
                        "file_path": rel,
                        "line": ln,
                        "title": "Kubernetes pod enables hostNetwork: true",
                        "snippet": raw.strip()[:160],
                        "detail": f"kind={doc_kind or 'Workload'}, hostNetwork=true",
                    }
                )
            elif hp_m := _K8S_HOST_PORT_RE.match(clean):
                port = int(hp_m.group(1))
                if port in _SENSITIVE_INTERNAL_PORTS:
                    findings.append(
                        {
                            "rule_id": "infra-exposed-sensitive-port",
                            "family": "kubernetes",
                            "severity": "high",
                            "cwe_id": "CWE-284",
                            "file_path": rel,
                            "line": ln,
                            "title": f"Kubernetes hostPort exposes sensitive internal port {port}",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'Workload'}, hostPort={port}",
                        }
                    )
            elif doc_kind == "Service" and svc_exposed_type:
                sp_m = _K8S_SVC_PORT_RE.match(clean)
                if sp_m:
                    port = int(sp_m.group(1))
                    if port in _SENSITIVE_INTERNAL_PORTS:
                        findings.append(
                            {
                                "rule_id": "infra-exposed-sensitive-port",
                                "family": "kubernetes",
                                "severity": "high",
                                "cwe_id": "CWE-284",
                                "file_path": rel,
                                "line": ln,
                                "title": f"Kubernetes {svc_exposed_type} Service exposes sensitive internal port {port}",
                                "snippet": raw.strip()[:160],
                                "detail": f"kind=Service, type={svc_exposed_type}, port={port}",
                            }
                        )

            if doc_kind in {"Role", "ClusterRole", ""}:
                if _K8S_INLINE_WILDCARD_VERBS_RE.match(clean):
                    findings.append(
                        {
                            "rule_id": "infra-k8s-wildcard-rbac",
                            "family": "kubernetes",
                            "severity": "critical",
                            "cwe_id": "CWE-269",
                            "file_path": rel,
                            "line": ln,
                            "title": "Kubernetes RBAC grants wildcard verbs: ['*']",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'Role'}, verbs=*",
                        }
                    )
                elif _K8S_VERBS_HEADER_RE.match(clean):
                    in_verbs = True
                    verbs_indent = indent
                elif in_verbs and _K8S_WILDCARD_ITEM_RE.match(clean):
                    findings.append(
                        {
                            "rule_id": "infra-k8s-wildcard-rbac",
                            "family": "kubernetes",
                            "severity": "critical",
                            "cwe_id": "CWE-269",
                            "file_path": rel,
                            "line": ln,
                            "title": "Kubernetes RBAC grants wildcard verbs: ['*']",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'Role'}, verbs=*",
                        }
                    )

            if doc_kind in {"ClusterRoleBinding", "RoleBinding", ""}:
                if re.match(r"^\s*roleRef\s*:\s*$", clean):
                    in_role_ref = True
                    role_ref_indent = indent
                elif in_role_ref and _K8S_CLUSTER_ADMIN_RE.match(clean):
                    findings.append(
                        {
                            "rule_id": "infra-k8s-cluster-admin-binding",
                            "family": "kubernetes",
                            "severity": "critical",
                            "cwe_id": "CWE-269",
                            "file_path": rel,
                            "line": ln,
                            "title": "Kubernetes RBAC binds cluster-admin ClusterRole",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'ClusterRoleBinding'}, roleRef=cluster-admin",
                        }
                    )
    return findings


def scan_infra_manifests(
    repo_root: Path,
    *,
    max_files: int = MAX_MANIFEST_FILES,
    max_findings: int = MAX_INFRA_FINDINGS,
) -> list[dict[str, Any]]:
    """Scan Docker Compose and Kubernetes YAML manifests for high-risk container/RBAC settings."""
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()
    scanned = 0

    for rel, fpath in _walk_repo_files(repo_root, max_files=MAX_WALK_FILES, skip_tests=True):
        lower_rel = rel.lower()
        if not lower_rel.endswith((".yml", ".yaml")):
            continue
        basename = posixpath.basename(lower_rel)
        is_compose = bool(_COMPOSE_FILE_RE.match(basename))
        is_k8s_path = bool(_K8S_PATH_RE.search(lower_rel))

        raw = _read_bounded_text(fpath)
        if not raw:
            continue
        clean = strip_comments_preserve_lines(raw, style="yaml")
        raw_lines = raw.splitlines()
        clean_lines = clean.splitlines()

        is_k8s_content = (
            not is_compose
            and any(_K8S_API_VERSION_RE.match(ln) for ln in clean_lines[:40])
            and any(_K8S_KIND_RE.match(ln) for ln in clean_lines[:40])
        )
        if not (is_compose or is_k8s_path or is_k8s_content):
            continue

        scanned += 1
        if scanned > max_files:
            break

        file_hits = (
            _scan_compose_manifest(rel, raw_lines, clean_lines)
            if is_compose
            else _scan_k8s_manifest(rel, raw_lines, clean_lines)
        )
        for hit in file_hits:
            dedup = (hit["file_path"], hit["line"], hit["rule_id"])
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            findings.append(hit)
            if len(findings) >= max_findings:
                return findings
    return findings


# =====================================================================
# Entry Point: apply_cross_service_bridges
# =====================================================================


def apply_cross_service_bridges(
    graph: Any,
    *,
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> dict[str, Any]:
    """Wire all 5 cross-service RPC/MQ/K8s bridges onto a duck-typed ``CallSupergraph``."""
    max_impls = max(1, int(getattr(graph, "_max_impls_per_interface", 8) or 8))
    all_files = list(
        dict.fromkeys([*file_lines.keys(), *syms_by_file.keys(), *graph.by_file.keys()])
    )

    jvm_files: list[tuple[str, list[Any], list[str], str]] = []
    clean_by_file: dict[str, tuple[str, list[Any], str]] = {}

    for rel in all_files:
        syms = _file_symbols(graph, syms_by_file, rel)
        lines = _get_lines(graph, file_lines, rel)
        if not lines:
            continue
        if syms:
            lang = syms[0].language
        else:
            ext = posixpath.splitext(rel)[1].lower()
            lang = {
                ".java": "java",
                ".kt": "kotlin",
                ".kts": "kotlin",
                ".go": "go",
                ".py": "python",
                ".ts": "typescript",
                ".tsx": "typescript",
                ".js": "javascript",
                ".jsx": "javascript",
            }.get(ext, "")
        if not lang:
            continue
        raw_source = "\n".join(lines)
        style = "hash" if lang == "python" else "c"
        clean_source = strip_comments_preserve_lines(raw_source, style=style)
        clean_by_file[rel] = (lang, syms, clean_source)
        if lang in {"java", "kotlin"}:
            jvm_files.append((rel, syms, lines, clean_source))

    feign_edges = _apply_spring_feign_bridges(graph, jvm_files, max_impls=max_impls)
    dubbo_edges = _apply_dubbo_bridges(graph, jvm_files, max_impls=max_impls)

    repo_root = getattr(graph, "repo_root", None)
    grpc_edges = 0
    infra_findings: list[dict[str, Any]] = []
    if isinstance(repo_root, Path) and repo_root.is_dir():
        grpc_edges = _apply_grpc_proto_bridges(
            graph, repo_root=repo_root, clean_by_file=clean_by_file, max_impls=max_impls
        )
        infra_findings = scan_infra_manifests(repo_root)
        for item in infra_findings:
            _record_metadata(graph, "infra_manifest_risks", item)

    mq_edges = _apply_mq_bridges(graph, clean_by_file, max_impls=max_impls)

    return {
        "feign_edges": feign_edges,
        "dubbo_edges": dubbo_edges,
        "grpc_edges": grpc_edges,
        "mq_edges": mq_edges,
        "infra_findings": len(infra_findings),
    }


__all__ = [
    "apply_cross_service_bridges",
    "parse_proto_services",
    "scan_infra_manifests",
    "strip_comments_preserve_lines",
]
