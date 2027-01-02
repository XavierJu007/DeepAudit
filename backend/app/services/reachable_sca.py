"""Offline-first reachable Software Composition Analysis (SCA)."""

from __future__ import annotations

import ast
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from app.services.audit_engine.reachable_sca import (
    _SKIP_DIRS,
    _is_test_path,
    _normalize_pkg,
)
from app.services.audit_engine.vuln_db.scanner import is_version_affected
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore
from app.utils.redaction import redact_secrets

logger = logging.getLogger(__name__)

_MAX_SOURCE_BYTES = 1_048_576
_MAX_SNIPPET_CHARS = 240
_OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_TIMEOUT_SECONDS = 10.0

_PY_EXTS = frozenset({".py"})
_JS_EXTS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
_JAVA_EXTS = frozenset({".java"})
_GO_EXTS = frozenset({".go"})
_SOURCE_EXTS = _PY_EXTS | _JS_EXTS | _JAVA_EXTS | _GO_EXTS

_REACHABILITY_RANK = {
    "reachable_confirmed": 0,
    "imported_only": 1,
    "unreachable_dependency": 2,
}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_OSV_ECOSYSTEM_MAP = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "golang": "Go",
    "maven": "Maven",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "packagist": "Packagist",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
}

_JS_IMPORT_FROM_RE = re.compile(
    r"""^\s*(?:import|export)\s+([^'";]+?)\s+from\s+['"]([^'"]+)['"]""",
)
_JS_SIDE_EFFECT_IMPORT_RE = re.compile(r"""^\s*import\s+['"]([^'"]+)['"]""")
_JS_REQUIRE_ASSIGN_RE = re.compile(
    r"""(?:const|let|var)\s+(\{[^}]+\}|[A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"""
)
_JS_REQUIRE_BARE_RE = re.compile(r"""\brequire\(\s*['"]([^'"]+)['"]\s*\)""")
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;")
_GO_IMPORT_SINGLE_RE = re.compile(r"""^\s*import\s+(?:([A-Za-z0-9_.]*)\s+)?"([^"]+)"\s*$""")
_GO_IMPORT_BLOCK_START_RE = re.compile(r"^\s*import\s*\(\s*$")
_GO_IMPORT_ENTRY_RE = re.compile(r"""^\s*(?:([A-Za-z0-9_.]*)\s+)?"([^"]+)"\s*(?://.*)?$""")


@dataclass(frozen=True)
class ReachabilityRule:
    ecosystem: str
    package: str
    affected_spec: str
    cve_id: str
    severity: str
    summary: str
    import_names: tuple[str, ...]
    vulnerable_symbols: tuple[str, ...]
    fixed_version: str = ""


CURATED_CVE_RULES: tuple[ReachabilityRule, ...] = (
    # Python (PyPI)
    ReachabilityRule(
        "PyPI",
        "pyyaml",
        "<5.4",
        "CVE-2020-14343",
        "critical",
        "PyYAML FullLoader allows arbitrary code execution via crafted YAML tags.",
        ("yaml",),
        ("load", "full_load", "unsafe_load", "FullLoader", "UnsafeLoader", "Loader"),
        "5.4",
    ),
    ReachabilityRule(
        "PyPI",
        "jinja2",
        "<3.1.4",
        "CVE-2024-34064",
        "medium",
        "Jinja2 xmlattr filter accepts keys with non-attribute characters enabling XSS.",
        ("jinja2",),
        ("Environment", "Template", "from_string", "xmlattr"),
        "3.1.4",
    ),
    ReachabilityRule(
        "PyPI",
        "django",
        ">=5.0,<5.0.8 || >=4.2,<4.2.15",
        "CVE-2024-42005",
        "critical",
        "Django QuerySet.values() and values_list() SQL injection via crafted JSON field keys.",
        ("django",),
        ("values", "values_list", "QuerySet"),
        "5.0.8",
    ),
    ReachabilityRule(
        "PyPI",
        "flask",
        "<2.3.2",
        "CVE-2023-30861",
        "high",
        "Flask may disclose permanent session cookie when Vary: Cookie header is omitted.",
        ("flask",),
        ("Flask", "session", "make_response"),
        "2.3.2",
    ),
    ReachabilityRule(
        "PyPI",
        "werkzeug",
        "<3.0.3",
        "CVE-2024-34069",
        "high",
        "Werkzeug interactive debugger PIN/CSRF bypass enables RCE when debug mode is reachable.",
        ("werkzeug",),
        ("DebuggedApplication", "run_simple"),
        "3.0.3",
    ),
    ReachabilityRule(
        "PyPI",
        "urllib3",
        ">=2.0.0,<2.0.7 || <1.26.17",
        "CVE-2023-43804",
        "high",
        "urllib3 does not strip Cookie headers on cross-origin HTTP redirects.",
        ("urllib3",),
        ("PoolManager", "HTTPConnectionPool", "HTTPSConnectionPool", "urlopen", "request"),
        "2.0.7",
    ),
    ReachabilityRule(
        "PyPI",
        "requests",
        "<2.32.0",
        "CVE-2024-35195",
        "medium",
        "Requests Session may skip TLS verification on subsequent requests after verify=False.",
        ("requests",),
        ("Session", "get", "post", "put", "delete", "request"),
        "2.32.0",
    ),
    ReachabilityRule(
        "PyPI",
        "cryptography",
        "<41.0.6",
        "CVE-2023-49083",
        "high",
        "cryptography NULL pointer dereference when loading crafted PKCS7 certificates.",
        ("cryptography",),
        ("load_der_pkcs7_certificates", "load_pem_pkcs7_certificates", "pkcs7"),
        "41.0.6",
    ),
    ReachabilityRule(
        "PyPI",
        "pillow",
        "<10.2.0",
        "CVE-2023-50447",
        "high",
        "Pillow ImageMath.eval arbitrary code execution via environment parameter.",
        ("PIL",),
        ("ImageMath", "eval"),
        "10.2.0",
    ),
    ReachabilityRule(
        "PyPI",
        "sqlalchemy",
        "<1.2.18",
        "CVE-2019-7548",
        "critical",
        "SQLAlchemy group_by parameter SQL injection when given unvalidated user input.",
        ("sqlalchemy",),
        ("group_by", "order_by", "text", "execute"),
        "1.2.18",
    ),
    ReachabilityRule(
        "PyPI",
        "lxml",
        "<4.9.1",
        "CVE-2022-2309",
        "high",
        "lxml NULL pointer dereference via crafted XML namespaces.",
        ("lxml",),
        ("fromstring", "parse", "XML", "XMLParser", "iterparse"),
        "4.9.1",
    ),
    ReachabilityRule(
        "PyPI",
        "paramiko",
        "<3.4.0",
        "CVE-2023-48795",
        "medium",
        "SSH prefix truncation attack (Terrapin) weakens integrity of SSH handshake extensions.",
        ("paramiko",),
        ("SSHClient", "Transport", "connect"),
        "3.4.0",
    ),
    ReachabilityRule(
        "PyPI",
        "aiohttp",
        "<3.9.2",
        "CVE-2024-23334",
        "high",
        "aiohttp static resource follow_symlinks=True allows directory traversal.",
        ("aiohttp",),
        ("add_static", "StaticResource", "Application"),
        "3.9.2",
    ),
    ReachabilityRule(
        "PyPI",
        "starlette",
        "<0.40.0",
        "CVE-2024-47874",
        "high",
        "Starlette unbounded multipart form parsing allows memory exhaustion DoS.",
        ("starlette",),
        ("form", "MultiPartParser", "Request", "Starlette"),
        "0.40.0",
    ),
    # JS/TS (npm)
    ReachabilityRule(
        "npm",
        "lodash",
        "<4.17.21",
        "CVE-2021-23337",
        "high",
        "Lodash template() command injection via crafted variable option.",
        ("lodash", "lodash-es"),
        ("template",),
        "4.17.21",
    ),
    ReachabilityRule(
        "npm",
        "minimist",
        "<1.2.6",
        "CVE-2021-44906",
        "critical",
        "minimist prototype pollution via crafted CLI flag keys.",
        ("minimist",),
        ("minimist",),
        "1.2.6",
    ),
    ReachabilityRule(
        "npm",
        "serialize-javascript",
        "<3.1.0",
        "CVE-2020-7660",
        "high",
        "serialize-javascript RCE via serialized RegExp flags.",
        ("serialize-javascript",),
        ("serialize",),
        "3.1.0",
    ),
    ReachabilityRule(
        "npm",
        "jsonwebtoken",
        "<9.0.0",
        "CVE-2022-23529",
        "high",
        "jsonwebtoken insecure secretOrPublicKey handling can allow arbitrary code execution.",
        ("jsonwebtoken",),
        ("verify", "sign", "decode"),
        "9.0.0",
    ),
    ReachabilityRule(
        "npm",
        "express",
        "<4.19.2",
        "CVE-2024-29041",
        "medium",
        "Express res.redirect() open redirect bypass using malformed URLs.",
        ("express",),
        ("redirect", "express"),
        "4.19.2",
    ),
    ReachabilityRule(
        "npm",
        "axios",
        "<1.7.4",
        "CVE-2024-39338",
        "high",
        "Axios protocol-relative URL handling enables SSRF and credential leakage.",
        ("axios",),
        ("get", "post", "put", "delete", "request", "create", "axios"),
        "1.7.4",
    ),
    ReachabilityRule(
        "npm",
        "ws",
        ">=8.0.0,<8.17.1",
        "CVE-2024-37890",
        "high",
        "ws crash DoS on HTTP request with excessive headers.",
        ("ws",),
        ("WebSocketServer", "WebSocket", "Server"),
        "8.17.1",
    ),
    ReachabilityRule(
        "npm",
        "qs",
        ">=6.0.0,<6.10.3",
        "CVE-2022-24999",
        "high",
        "qs prototype pollution allows crashing Express apps via __proto__ query parameter.",
        ("qs",),
        ("parse",),
        "6.10.3",
    ),
    ReachabilityRule(
        "npm",
        "tar",
        "<6.1.7",
        "CVE-2021-37701",
        "high",
        "node-tar arbitrary file overwrite via symlink collision.",
        ("tar",),
        ("extract", "x", "Unpack"),
        "6.1.7",
    ),
    ReachabilityRule(
        "npm",
        "ejs",
        "<3.1.7",
        "CVE-2022-29078",
        "critical",
        "EJS server-side template injection RCE via outputFunctionName.",
        ("ejs",),
        ("render", "renderFile", "compile"),
        "3.1.7",
    ),
    ReachabilityRule(
        "npm",
        "handlebars",
        "<4.7.7",
        "CVE-2021-23369",
        "critical",
        "Handlebars remote code execution via crafted templates.",
        ("handlebars",),
        ("compile", "template", "precompile"),
        "4.7.7",
    ),
    ReachabilityRule(
        "npm",
        "vm2",
        "<3.9.15",
        "CVE-2023-29017",
        "critical",
        "vm2 sandbox escape leading to remote code execution.",
        ("vm2",),
        ("VM", "NodeVM", "run", "runFile"),
        "3.9.15",
    ),
    ReachabilityRule(
        "npm",
        "marked",
        "<4.0.10",
        "CVE-2022-21680",
        "high",
        "marked ReDoS vulnerability in block.def regex.",
        ("marked",),
        ("marked", "parse"),
        "4.0.10",
    ),
    # Java (Maven)
    ReachabilityRule(
        "Maven",
        "org.apache.logging.log4j:log4j-core",
        ">=2.0,<2.15.0",
        "CVE-2021-44228",
        "critical",
        "Apache Log4j2 JNDI lookup injection (Log4Shell) allows remote code execution.",
        ("org.apache.logging.log4j",),
        ("getLogger", "info", "error", "warn", "debug", "fatal", "lookup"),
        "2.17.1",
    ),
    ReachabilityRule(
        "Maven",
        "com.fasterxml.jackson.core:jackson-databind",
        ">=2.0.0,<2.13.4.2",
        "CVE-2022-42003",
        "high",
        "Resource exhaustion via deeply nested JSON arrays in jackson-databind.",
        ("com.fasterxml.jackson.databind",),
        ("ObjectMapper", "readValue", "readTree", "enableDefaultTyping"),
        "2.13.4.2",
    ),
    ReachabilityRule(
        "Maven",
        "org.springframework:spring-core",
        ">=6.1.0,<6.1.14",
        "CVE-2024-38820",
        "medium",
        "Spring DataBinder disallowedFields locale case bypass.",
        ("org.springframework.core", "org.springframework.validation"),
        ("DataBinder", "WebDataBinder", "setDisallowedFields", "bind"),
        "6.1.14",
    ),
    ReachabilityRule(
        "Maven",
        "org.springframework:spring-webmvc",
        ">=6.1.0,<6.1.13",
        "CVE-2024-38816",
        "high",
        "Spring WebMvc functional web framework path traversal.",
        ("org.springframework.web.servlet",),
        ("RouterFunctions", "resource", "resources", "DispatcherServlet"),
        "6.1.13",
    ),
    ReachabilityRule(
        "Maven",
        "com.alibaba:fastjson",
        "<1.2.83",
        "CVE-2022-25845",
        "critical",
        "Fastjson AutoType deserialization bypass enables remote code execution.",
        ("com.alibaba.fastjson",),
        ("parseObject", "parse", "parseArray", "JSON"),
        "1.2.83",
    ),
    ReachabilityRule(
        "Maven",
        "org.apache.commons:commons-text",
        ">=1.5,<1.10.0",
        "CVE-2022-42889",
        "critical",
        "Apache Commons Text StringSubstitutor variable interpolation RCE (Text4Shell).",
        ("org.apache.commons.text",),
        ("StringSubstitutor", "createInterpolator", "replace"),
        "1.10.0",
    ),
    ReachabilityRule(
        "Maven",
        "org.apache.shiro:shiro-core",
        "<1.12.0",
        "CVE-2023-34050",
        "critical",
        "Apache Shiro rememberMe/path handling bypass.",
        ("org.apache.shiro",),
        ("SecurityUtils", "getSubject", "DefaultSecurityManager", "CookieRememberMeManager"),
        "1.12.0",
    ),
    ReachabilityRule(
        "Maven",
        "org.yaml:snakeyaml",
        "<2.0",
        "CVE-2022-1471",
        "critical",
        "SnakeYAML Constructor allows arbitrary class instantiation during YAML parsing.",
        ("org.yaml.snakeyaml",),
        ("Yaml", "load", "loadAll", "loadAs", "Constructor"),
        "2.0",
    ),
    # Go
    ReachabilityRule(
        "Go",
        "golang.org/x/crypto",
        "<0.31.0",
        "CVE-2024-45337",
        "critical",
        "Misuse of ServerConfig.PublicKeyCallback in golang.org/x/crypto/ssh can bypass auth.",
        ("golang.org/x/crypto/ssh", "golang.org/x/crypto"),
        ("NewServerConn", "PublicKeyCallback", "ServerConfig", "Dial"),
        "0.31.0",
    ),
    ReachabilityRule(
        "Go",
        "golang.org/x/net",
        "<0.17.0",
        "CVE-2023-39325",
        "high",
        "Go HTTP/2 Rapid Reset DoS vulnerability.",
        ("golang.org/x/net/http2", "golang.org/x/net/html", "golang.org/x/net"),
        ("ConfigureServer", "Server", "ServeConn", "Render", "Parse"),
        "0.17.0",
    ),
    ReachabilityRule(
        "Go",
        "github.com/gin-gonic/gin",
        "<1.9.1",
        "CVE-2023-29400",
        "medium",
        "Gin trusted proxies misconfiguration spoofs ClientIP.",
        ("github.com/gin-gonic/gin",),
        ("Default", "New", "ClientIP", "SetTrustedProxies"),
        "1.9.1",
    ),
    ReachabilityRule(
        "Go",
        "github.com/dgrijalva/jwt-go",
        "<4.0.0",
        "CVE-2020-26160",
        "high",
        "dgrijalva/jwt-go aud claim bypass when slice provided.",
        ("github.com/dgrijalva/jwt-go",),
        ("Parse", "ParseWithClaims", "VerifyAudience", "NewWithClaims"),
        "4.0.0",
    ),
    ReachabilityRule(
        "Go",
        "gopkg.in/yaml.v2",
        "<2.2.8",
        "CVE-2022-3064",
        "high",
        "go-yaml v2 excessive resource consumption DoS.",
        ("gopkg.in/yaml.v2",),
        ("Unmarshal", "UnmarshalStrict", "NewDecoder", "Decode"),
        "2.2.8",
    ),
    ReachabilityRule(
        "Go",
        "gopkg.in/yaml.v3",
        "<3.0.1",
        "CVE-2022-28948",
        "high",
        "go-yaml v3 infinite loop DoS parsing malicious alias/document.",
        ("gopkg.in/yaml.v3",),
        ("Unmarshal", "NewDecoder", "Decode"),
        "3.0.1",
    ),
)


def parse_affected_spec(spec: str) -> list[dict[str, str]]:
    """Parse specs like '<5.4' or '>=5.0,<5.0.8 || >=4.2,<4.2.15' into vuln_db ranges."""
    ranges: list[dict[str, str]] = []
    for branch in str(spec or "").split("||"):
        branch = branch.strip()
        if not branch:
            continue
        entry: dict[str, str] = {"introduced": "0"}
        for clause in branch.split(","):
            token = clause.strip()
            if token.startswith(">="):
                entry["introduced"] = token[2:].strip() or "0"
            elif token.startswith("<="):
                entry["last_affected"] = token[2:].strip()
            elif token.startswith("<"):
                entry["fixed"] = token[1:].strip()
        ranges.append(entry)
    return ranges


def _infer_import_names(ecosystem: str, package: str) -> tuple[str, ...]:
    eco = ecosystem.strip().lower()
    pkg = package.strip()
    if eco == "pypi":
        base = pkg.replace("-", "_").replace(".", "_").lower()
        return (base,)
    if eco == "npm":
        return (pkg,)
    if eco == "maven":
        if ":" in pkg:
            group_id, artifact_id = pkg.split(":", 1)
            artifact_prefix = artifact_id.split("-", 1)[0]
            return (group_id, f"{group_id}.{artifact_prefix}")
        return (pkg,)
    if eco in {"go", "golang"}:
        return (pkg,)
    return (pkg.split("/")[-1],)


def _trim_snippet(text: str) -> str:
    return redact_secrets(text.strip())[:_MAX_SNIPPET_CHARS]


@dataclass
class _FileImportRecord:
    lang: str
    file_path: str
    imports: list[tuple[str, int, str]]  # (module, line, snippet)
    invoked_symbols: dict[str, list[tuple[str, int, str]]]  # module -> [(sym, line, snippet)]


def _resolve_python_call_root(
    node: ast.expr,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, tuple[str, str]],
    instance_aliases: dict[str, str],
) -> tuple[str | None, str | None]:
    """Resolve an expression root to (module, optional_symbol) without guessing unrelated objects."""
    cur: ast.expr = node
    while True:
        if isinstance(cur, ast.Attribute):
            cur = cur.value
            continue
        if isinstance(cur, ast.Call):
            cur = cur.func
            continue
        break
    if isinstance(cur, ast.Name):
        if cur.id in module_aliases:
            return module_aliases[cur.id], None
        if cur.id in symbol_aliases:
            return symbol_aliases[cur.id]
        if cur.id in instance_aliases:
            return instance_aliases[cur.id], None
    return None, None


def _extract_python_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    try:
        tree = ast.parse(text, filename=rel_posix)
    except SyntaxError:
        return None

    lines = text.splitlines()

    def line_snippet(lineno: int) -> str:
        return _trim_snippet(lines[lineno - 1]) if 0 < lineno <= len(lines) else ""

    imports: list[tuple[str, int, str]] = []
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, tuple[str, str]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                root_mod = mod.split(".", 1)[0]
                local = alias.asname or root_mod
                module_aliases[local] = mod
                if alias.asname is None:
                    module_aliases[mod] = mod
                imports.append((mod, node.lineno, line_snippet(node.lineno)))
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            mod = node.module
            imports.append((mod, node.lineno, line_snippet(node.lineno)))
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                symbol_aliases[local] = (mod, alias.name)
                module_aliases.setdefault(local, f"{mod}.{alias.name}")

    if not imports:
        return None

    # Track 1-hop instance bindings like `s = requests.Session()` or `client = SSHClient()`.
    instance_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        target_name: str | None = None
        value_expr: ast.expr | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value_expr = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            target_name = node.target.id
            value_expr = node.value
        if target_name and isinstance(value_expr, ast.Call):
            resolved_mod, _ = _resolve_python_call_root(
                value_expr.func, module_aliases, symbol_aliases, instance_aliases
            )
            if resolved_mod:
                instance_aliases[target_name] = resolved_mod

    invoked: dict[str, list[tuple[str, int, str]]] = {}

    def record_call(mod: str, sym: str, lineno: int) -> None:
        # Attribute imports recorded as `mod.sym` should also credit the parent module entry.
        invoked.setdefault(mod, []).append((sym, lineno, line_snippet(lineno)))
        for imp_mod, _, _ in imports:
            if imp_mod != mod and (mod.startswith(f"{imp_mod}.") or imp_mod.startswith(f"{mod}.")):
                invoked.setdefault(imp_mod, []).append((sym, lineno, line_snippet(lineno)))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in symbol_aliases:
                mod, orig_sym = symbol_aliases[func.id]
                record_call(mod, orig_sym, node.lineno)
        elif isinstance(func, ast.Attribute):
            resolved_mod, root_sym = _resolve_python_call_root(
                func.value, module_aliases, symbol_aliases, instance_aliases
            )
            if resolved_mod:
                if root_sym:
                    record_call(resolved_mod, root_sym, node.lineno)
                record_call(resolved_mod, func.attr, node.lineno)

    return _FileImportRecord(
        lang="python",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )


def _extract_js_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    lines = text.splitlines()
    imports: list[tuple[str, int, str]] = []
    aliases: list[tuple[str, str]] = []  # (local_name, module)
    named_imports: list[tuple[str, str, str]] = []  # (local_name, orig_sym, module)
    inline_require_calls: list[tuple[str, int, str]] = []

    def bind_specifier(spec: str, mod: str) -> None:
        cleaned = spec.strip()
        if not cleaned:
            return
        if cleaned.startswith("* as "):
            aliases.append((cleaned[5:].strip(), mod))
            return
        if cleaned.startswith("{") and cleaned.endswith("}"):
            for part in cleaned[1:-1].split(","):
                item = part.strip()
                if not item:
                    continue
                if " as " in item:
                    orig, local = (p.strip() for p in item.split(" as ", 1))
                elif ":" in item:
                    orig, local = (p.strip() for p in item.split(":", 1))
                else:
                    orig = local = item
                if orig and local:
                    named_imports.append((local, orig, mod))
            return
        if "," in cleaned:
            first, rest = cleaned.split(",", 1)
            bind_specifier(first, mod)
            bind_specifier(rest, mod)
            return
        aliases.append((cleaned, mod))

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        matched = False
        m_from = _JS_IMPORT_FROM_RE.match(raw_line)
        if m_from:
            imports.append((m_from.group(2), lineno, _trim_snippet(raw_line)))
            bind_specifier(m_from.group(1), m_from.group(2))
            matched = True
        if not matched:
            m_side = _JS_SIDE_EFFECT_IMPORT_RE.match(raw_line)
            if m_side:
                imports.append((m_side.group(1), lineno, _trim_snippet(raw_line)))
                matched = True
        for m_req in _JS_REQUIRE_ASSIGN_RE.finditer(raw_line):
            imports.append((m_req.group(2), lineno, _trim_snippet(raw_line)))
            bind_specifier(m_req.group(1), m_req.group(2))
            matched = True
        if not matched:
            for m_bare in _JS_REQUIRE_BARE_RE.finditer(raw_line):
                mod = m_bare.group(1)
                imports.append((mod, lineno, _trim_snippet(raw_line)))
                if raw_line[m_bare.end() :].lstrip().startswith("("):
                    inline_require_calls.append((mod, lineno, _trim_snippet(raw_line)))

    if not imports:
        return None

    # Track 1-hop instance assignments like `const vm = new VM()` or `const app = express()`.
    alias_lookup = dict(aliases)
    alias_lookup.update({local: mod for local, _, mod in named_imports})
    instance_re = re.compile(
        r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?([A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*)?\s*\("""
    )
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        for m_inst in instance_re.finditer(raw_line):
            var_name, ctor_name = m_inst.group(1), m_inst.group(2)
            if ctor_name in alias_lookup:
                alias_lookup.setdefault(var_name, alias_lookup[ctor_name])

    invoked: dict[str, list[tuple[str, int, str]]] = {}
    for mod, lineno, snippet in inline_require_calls:
        pkg_sym = mod.split("/", 1)[0]
        invoked.setdefault(mod, []).append((pkg_sym, lineno, snippet))

    import_lines = {ln for _, ln, _ in imports}
    alias_re_pairs = [
        (mod, re.compile(rf"\b{re.escape(local)}\s*\("), local)
        for local, mod in aliases
        if local.isidentifier() or "$" in local
    ]
    member_re_pairs = [
        (mod, re.compile(rf"\b{re.escape(local)}\s*\.\s*([A-Za-z_$][\w$]*)\s*\("))
        for local, mod in alias_lookup.items()
        if local.isidentifier() or "$" in local
    ]
    named_re_pairs = [
        (mod, orig, re.compile(rf"\b{re.escape(local)}\s*\("))
        for local, orig, mod in named_imports
        if local.isidentifier() or "$" in local
    ]

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        if lineno in import_lines and not re.search(r"require\([^)]+\)\s*\(", raw_line):
            continue
        snippet = _trim_snippet(raw_line)
        for mod, rx, local in alias_re_pairs:
            if rx.search(raw_line):
                invoked.setdefault(mod, []).append((local, lineno, snippet))
        for mod, rx in member_re_pairs:
            for m in rx.finditer(raw_line):
                invoked.setdefault(mod, []).append((m.group(1), lineno, snippet))
        for mod, orig, rx in named_re_pairs:
            if rx.search(raw_line):
                invoked.setdefault(mod, []).append((orig, lineno, snippet))

    return _FileImportRecord(
        lang="javascript",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )


def _extract_java_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    lines = text.splitlines()
    imports: list[tuple[str, int, str]] = []
    import_lines: set[int] = set()
    for lineno, raw_line in enumerate(lines, start=1):
        m = _JAVA_IMPORT_RE.match(raw_line)
        if m:
            imports.append((m.group(1), lineno, _trim_snippet(raw_line)))
            import_lines.add(lineno)
    if not imports:
        return None

    invoked: dict[str, list[tuple[str, int, str]]] = {}
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    imported_mods = [mod for mod, _, _ in imports]
    for lineno, raw_line in enumerate(lines, start=1):
        if lineno in import_lines:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        snippet = _trim_snippet(raw_line)
        for m in call_re.finditer(raw_line):
            sym = m.group(1)
            if sym in {"if", "for", "while", "switch", "catch", "return"}:
                continue
            for mod in imported_mods:
                invoked.setdefault(mod, []).append((sym, lineno, snippet))

    return _FileImportRecord(
        lang="java",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )


def _default_go_alias(import_path: str) -> str:
    last = import_path.rstrip("/").rsplit("/", 1)[-1]
    if last.endswith("-go"):
        last = last[:-3]
    if re.match(r"^v\d+$", last):
        parts = import_path.rstrip("/").split("/")
        if len(parts) >= 2:
            last = parts[-2]
    if ".v" in last:
        last = last.split(".v", 1)[0]
    return last


def _extract_go_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    lines = text.splitlines()
    imports: list[tuple[str, int, str]] = []
    aliases: list[tuple[str, str]] = []
    import_lines: set[int] = set()
    in_block = False

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if in_block:
            import_lines.add(lineno)
            if stripped == ")":
                in_block = False
                continue
            if not stripped or stripped.startswith("//"):
                continue
            m_entry = _GO_IMPORT_ENTRY_RE.match(raw_line)
            if m_entry:
                alias, path = m_entry.group(1) or "", m_entry.group(2)
                imports.append((path, lineno, _trim_snippet(raw_line)))
                if alias != "_":
                    aliases.append((alias or _default_go_alias(path), path))
            continue

        if _GO_IMPORT_BLOCK_START_RE.match(raw_line):
            in_block = True
            import_lines.add(lineno)
            continue

        m_single = _GO_IMPORT_SINGLE_RE.match(raw_line)
        if m_single:
            import_lines.add(lineno)
            alias, path = m_single.group(1) or "", m_single.group(2)
            imports.append((path, lineno, _trim_snippet(raw_line)))
            if alias != "_":
                aliases.append((alias or _default_go_alias(path), path))

    if not imports:
        return None

    invoked: dict[str, list[tuple[str, int, str]]] = {}
    alias_pairs = [
        (path, re.compile(rf"\b{re.escape(alias)}\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("))
        for alias, path in aliases
        if alias and alias != "."
    ]
    dot_paths = [path for alias, path in aliases if alias == "."]
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

    for lineno, raw_line in enumerate(lines, start=1):
        if lineno in import_lines:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        snippet = _trim_snippet(raw_line)
        for path, rx in alias_pairs:
            for m in rx.finditer(raw_line):
                invoked.setdefault(path, []).append((m.group(1), lineno, snippet))
        if dot_paths:
            for m in call_re.finditer(raw_line):
                for path in dot_paths:
                    invoked.setdefault(path, []).append((m.group(1), lineno, snippet))

    return _FileImportRecord(
        lang="go",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )


def _scan_source_imports(root: Path) -> tuple[list[_FileImportRecord], int]:
    records: list[_FileImportRecord] = []
    scanned_count = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel_posix = fpath.relative_to(root).as_posix()
            if _is_test_path(rel_posix):
                continue
            ext = fpath.suffix.lower()
            if ext not in _SOURCE_EXTS:
                continue
            try:
                if fpath.stat().st_size > _MAX_SOURCE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            scanned_count += 1
            if ext in _PY_EXTS:
                rec = _extract_python_facts(rel_posix, text)
            elif ext in _JS_EXTS:
                rec = _extract_js_facts(rel_posix, text)
            elif ext in _JAVA_EXTS:
                rec = _extract_java_facts(rel_posix, text)
            else:
                rec = _extract_go_facts(rel_posix, text)
            if rec is not None:
                records.append(rec)

    return records, scanned_count


def _module_matches_import_name(imported: str, target: str, lang: str) -> bool:
    if lang == "python":
        return imported == target or imported.startswith(f"{target}.")
    if lang == "javascript":
        return imported == target or imported.startswith(f"{target}/")
    if lang == "java":
        return imported == target or imported.startswith(f"{target}.")
    if lang == "go":
        return imported == target or imported.startswith(f"{target}/")
    return imported == target


def _evaluate_reachability(
    ecosystem: str,
    import_names: tuple[str, ...],
    vulnerable_symbols: tuple[str, ...],
    file_records: list[_FileImportRecord],
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    eco = ecosystem.strip().lower()
    expected_lang = {
        "pypi": "python",
        "npm": "javascript",
        "maven": "java",
        "go": "go",
        "golang": "go",
    }.get(eco)

    import_sites: list[dict[str, Any]] = []
    call_sites: list[dict[str, Any]] = []
    seen_imports: set[tuple[str, int]] = set()
    seen_calls: set[tuple[str, int, str]] = set()
    vuln_sym_set = set(vulnerable_symbols)

    for rec in file_records:
        if expected_lang and rec.lang != expected_lang:
            continue
        matched_mods = [
            mod
            for mod, _, _ in rec.imports
            if any(_module_matches_import_name(mod, name, rec.lang) for name in import_names)
        ]
        if not matched_mods:
            continue
        for mod, line, snippet in rec.imports:
            if any(_module_matches_import_name(mod, name, rec.lang) for name in import_names):
                key = (rec.file_path, line)
                if key not in seen_imports:
                    seen_imports.add(key)
                    import_sites.append(
                        {"file_path": rec.file_path, "line": line, "snippet": snippet}
                    )
        if not vuln_sym_set:
            continue
        for mod in matched_mods:
            for sym, line, snippet in rec.invoked_symbols.get(mod, ()):
                if sym in vuln_sym_set:
                    ckey = (rec.file_path, line, sym)
                    if ckey not in seen_calls:
                        seen_calls.add(ckey)
                        call_sites.append(
                            {
                                "file_path": rec.file_path,
                                "line": line,
                                "symbol": sym,
                                "snippet": snippet,
                            }
                        )

    if call_sites:
        return "reachable_confirmed", import_sites, call_sites
    if import_sites:
        return "imported_only", import_sites, []
    return "unreachable_dependency", [], []


def _query_online_osv(
    deps: list[tuple[str, str, str, str]],
    *,
    transport: httpx.BaseTransport | None = None,
) -> list[dict[str, Any]]:
    unique_queries: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for eco, pkg, version, _ in deps:
        osv_eco = _OSV_ECOSYSTEM_MAP.get(eco.strip().lower())
        if not osv_eco:
            continue
        key = (osv_eco, pkg, version)
        if key not in seen:
            seen.add(key)
            unique_queries.append(key)
    if not unique_queries:
        return []

    payload = {
        "queries": [
            {"version": version, "package": {"name": pkg, "ecosystem": osv_eco}}
            for osv_eco, pkg, version in unique_queries
        ]
    }
    try:
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=_OSV_TIMEOUT_SECONDS,
            transport=transport,
        ) as client:
            resp = client.post(_OSV_QUERYBATCH_URL, json=payload)
            resp.raise_for_status()
            body = resp.json()
    except (httpx.HTTPError, ValueError, OSError) as exc:
        logger.warning("Online OSV querybatch failed; falling back to offline results: %s", exc)
        return []

    results = body.get("results") if isinstance(body, dict) else None
    if not isinstance(results, list):
        return []

    hits: list[dict[str, Any]] = []
    for (osv_eco, pkg, version), entry in zip(unique_queries, results, strict=False):
        if not isinstance(entry, dict):
            continue
        for vuln in entry.get("vulns") or ():
            if not isinstance(vuln, dict) or not vuln.get("id"):
                continue
            hits.append(
                {
                    "cve_id": str(vuln["id"]),
                    "ecosystem": osv_eco,
                    "package": pkg,
                    "installed_version": version,
                    "fixed_version": "",
                    "severity": str(vuln.get("severity") or "medium").lower()
                    if isinstance(vuln.get("severity"), str)
                    else "medium",
                    "summary": str(vuln.get("summary") or f"OSV advisory {vuln['id']}")[:500],
                    "source": "osv_online",
                }
            )
    return hits


def analyze_reachable_sca(
    project_root: Path,
    *,
    online_osv: bool = False,
    store: OfflineVulnDbStore | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Run offline-first dependency vulnerability matching and source reachability analysis."""
    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        return {
            "summary": {
                "total_dependencies": 0,
                "total_vulnerabilities": 0,
                "reachable_confirmed": 0,
                "imported_only": 0,
                "unreachable_dependency": 0,
                "noise_reduction_pct": 0.0,
                "source_files_scanned": 0,
            },
            "findings": [],
        }

    # Lazy import avoids circular dependency with sbom_service.py.
    from app.services.sbom_service import _collect_dependencies

    deps = _collect_dependencies(root)
    unique_dep_keys = {(eco.lower(), _normalize_pkg(eco, pkg), ver) for eco, pkg, ver, _ in deps}
    file_records, source_files_scanned = _scan_source_imports(root)

    active_store = store if store is not None else OfflineVulnDbStore()

    curated_by_pkg: dict[tuple[str, str], list[ReachabilityRule]] = {}
    curated_by_id: dict[tuple[str, str, str], ReachabilityRule] = {}
    for rule in CURATED_CVE_RULES:
        pkg_key = (rule.ecosystem.lower(), _normalize_pkg(rule.ecosystem, rule.package))
        curated_by_pkg.setdefault(pkg_key, []).append(rule)
        curated_by_id[(rule.cve_id.upper(), pkg_key[0], pkg_key[1])] = rule

    store_by_pkg: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for cve in active_store.all_cves():
        eco = str(cve.get("ecosystem") or "")
        pkg = str(cve.get("package") or "")
        store_by_pkg.setdefault((eco.lower(), _normalize_pkg(eco, pkg)), []).append(cve)

    manifest_map: dict[tuple[str, str, str], str] = {}
    findings_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    def add_finding(
        *,
        cve_id: str,
        ecosystem: str,
        package: str,
        installed_version: str,
        fixed_version: str,
        severity: str,
        summary: str,
        manifest_path: str,
        source: str,
        import_names: tuple[str, ...],
        vulnerable_symbols: tuple[str, ...],
    ) -> None:
        dedup_key = (
            cve_id.upper(),
            ecosystem.lower(),
            _normalize_pkg(ecosystem, package),
            installed_version,
        )
        if dedup_key in findings_by_key:
            return
        reachability, import_sites, call_sites = _evaluate_reachability(
            ecosystem, import_names, vulnerable_symbols, file_records
        )
        norm_sev = severity.strip().lower() if severity else "medium"
        if norm_sev not in _SEVERITY_RANK:
            norm_sev = "medium"
        findings_by_key[dedup_key] = {
            "cve_id": cve_id,
            "ecosystem": ecosystem,
            "package": package,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
            "severity": norm_sev,
            "summary": summary,
            "manifest_path": manifest_path,
            "source": source,
            "reachability": reachability,
            "import_sites": import_sites,
            "call_sites": call_sites,
            "vulnerable_symbols": list(vulnerable_symbols),
        }

    for eco, pkg, version, manifest_rel in deps:
        pkg_key = (eco.lower(), _normalize_pkg(eco, pkg))
        manifest_map.setdefault((pkg_key[0], pkg_key[1], version), manifest_rel)

        # 1. Curated high-impact CVE rules with explicit vulnerable symbols
        for rule in curated_by_pkg.get(pkg_key, ()):
            if is_version_affected(version, parse_affected_spec(rule.affected_spec)):
                add_finding(
                    cve_id=rule.cve_id,
                    ecosystem=eco,
                    package=pkg,
                    installed_version=version,
                    fixed_version=rule.fixed_version,
                    severity=rule.severity,
                    summary=rule.summary,
                    manifest_path=manifest_rel,
                    source="curated",
                    import_names=rule.import_names,
                    vulnerable_symbols=rule.vulnerable_symbols,
                )

        # 2. OfflineVulnDbStore advisories (inherit symbols when matching curated CVE)
        for cve in store_by_pkg.get(pkg_key, ()):
            if not is_version_affected(version, cve.get("affected_ranges", [])):
                continue
            vid = str(cve["id"])
            curated = curated_by_id.get((vid.upper(), pkg_key[0], pkg_key[1]))
            import_names = (
                curated.import_names if curated is not None else _infer_import_names(eco, pkg)
            )
            symbols = curated.vulnerable_symbols if curated is not None else ()
            add_finding(
                cve_id=vid,
                ecosystem=eco,
                package=pkg,
                installed_version=version,
                fixed_version=str(cve.get("fixed_version") or ""),
                severity=str(cve.get("severity") or "medium"),
                summary=str(cve.get("summary") or ""),
                manifest_path=manifest_rel,
                source="curated" if curated is not None else "offline_db",
                import_names=import_names,
                vulnerable_symbols=symbols,
            )

    # 3. Optional online OSV querybatch (disabled by default)
    if online_osv and deps:
        for hit in _query_online_osv(deps, transport=transport):
            eco = hit["ecosystem"]
            pkg = hit["package"]
            ver = hit["installed_version"]
            pkg_key = (eco.lower(), _normalize_pkg(eco, pkg))
            curated = curated_by_id.get((hit["cve_id"].upper(), pkg_key[0], pkg_key[1]))
            add_finding(
                cve_id=hit["cve_id"],
                ecosystem=eco,
                package=pkg,
                installed_version=ver,
                fixed_version=hit["fixed_version"],
                severity=hit["severity"],
                summary=hit["summary"],
                manifest_path=manifest_map.get((pkg_key[0], pkg_key[1], ver), ""),
                source="osv_online",
                import_names=(
                    curated.import_names if curated is not None else _infer_import_names(eco, pkg)
                ),
                vulnerable_symbols=curated.vulnerable_symbols if curated is not None else (),
            )

    findings = sorted(
        findings_by_key.values(),
        key=lambda f: (
            _REACHABILITY_RANK.get(f["reachability"], 9),
            _SEVERITY_RANK.get(f["severity"], 9),
            f["cve_id"],
            f["package"],
        ),
    )

    total_vulns = len(findings)
    reachable_confirmed = sum(1 for f in findings if f["reachability"] == "reachable_confirmed")
    imported_only = sum(1 for f in findings if f["reachability"] == "imported_only")
    unreachable = sum(1 for f in findings if f["reachability"] == "unreachable_dependency")
    noise_reduction_pct = round((unreachable / total_vulns) * 100.0, 1) if total_vulns else 0.0

    return {
        "summary": {
            "total_dependencies": len(unique_dep_keys),
            "total_vulnerabilities": total_vulns,
            "reachable_confirmed": reachable_confirmed,
            "imported_only": imported_only,
            "unreachable_dependency": unreachable,
            "noise_reduction_pct": noise_reduction_pct,
            "source_files_scanned": source_files_scanned,
        },
        "findings": findings,
    }
