"""Deterministic post-audit cross-finding Attack-Chain Composer.

Correlates non-FP CandidateFindings into 2-to-3-hop multi-step risk chains using
strict capability-primitive transition rules and deterministic shared-asset
extraction. Zero LLM calls, zero fabricated edges, and zero mutation of
individual finding severities.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from .agents.prompts import is_chinese_output

# Strict producer -> consumer capability composition rules.
_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "auth_bypass": (
        "file_write",
        "db_write_sqli",
        "deserialization",
        "code_exec_rce",
        "file_read_ssrf",
    ),
    "file_read_ssrf": ("info_leak", "auth_bypass", "deserialization"),
    "info_leak": ("auth_bypass", "deserialization", "code_exec_rce"),
    "db_write_sqli": ("deserialization", "code_exec_rce"),
    "file_write": ("code_exec_rce", "deserialization"),
}

_CONFIDENCE_RANK = {"confirmed": 3, "supported": 2, "candidate": 1}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_RANK_TO_SEVERITY = {4: "critical", 3: "high", 2: "medium", 1: "low"}
_DYNAMIC_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc", "tier_b_script"})

_CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.I)

_CWE_PRIMITIVE_MAP: dict[str, str] = {
    "CWE-502": "deserialization",
    "CWE-77": "code_exec_rce",
    "CWE-78": "code_exec_rce",
    "CWE-94": "code_exec_rce",
    "CWE-95": "code_exec_rce",
    "CWE-96": "code_exec_rce",
    "CWE-470": "code_exec_rce",
    "CWE-917": "code_exec_rce",
    "CWE-1336": "code_exec_rce",
    "CWE-89": "db_write_sqli",
    "CWE-564": "db_write_sqli",
    "CWE-943": "db_write_sqli",
    "CWE-434": "file_write",
    "CWE-918": "file_read_ssrf",
    "CWE-611": "file_read_ssrf",
    "CWE-98": "file_read_ssrf",
    "CWE-269": "auth_bypass",
    "CWE-284": "auth_bypass",
    "CWE-285": "auth_bypass",
    "CWE-287": "auth_bypass",
    "CWE-288": "auth_bypass",
    "CWE-290": "auth_bypass",
    "CWE-306": "auth_bypass",
    "CWE-345": "auth_bypass",
    "CWE-347": "auth_bypass",
    "CWE-384": "auth_bypass",
    "CWE-613": "auth_bypass",
    "CWE-639": "auth_bypass",
    "CWE-862": "auth_bypass",
    "CWE-863": "auth_bypass",
    "CWE-200": "info_leak",
    "CWE-209": "info_leak",
    "CWE-215": "info_leak",
    "CWE-312": "info_leak",
    "CWE-321": "info_leak",
    "CWE-522": "info_leak",
    "CWE-532": "info_leak",
    "CWE-538": "info_leak",
    "CWE-540": "info_leak",
    "CWE-798": "info_leak",
}

_PATH_TRAVERSAL_CWES = frozenset({"CWE-22", "CWE-23", "CWE-29", "CWE-36", "CWE-73"})

_FILE_WRITE_HINT_RE = re.compile(
    r"\b(?:file[_\s-]?write|arbitrary[_\s-]?file[_\s-]?write|file[_\s-]?upload|"
    r"unrestricted[_\s-]?upload|zip[_\s-]?slip|zipslip|overwrite|upload|"
    r"fileoutputstream|filewriter|transferto|move_uploaded_file|file_put_contents|"
    r"writebytearraytofile|writestringtofile|write_text|write_bytes|extractall|"
    r"unpack_archive)\b|文件上传|任意文件写|文件写入|文件覆盖|压缩包穿越",
    re.I,
)
_FILE_READ_HINT_RE = re.compile(
    r"\b(?:file[_\s-]?read|arbitrary[_\s-]?file[_\s-]?read|file[_\s-]?download|"
    r"arbitrary[_\s-]?file[_\s-]?download|download|ssrf|xxe|lfi|readfile|"
    r"fileinputstream|readallbytes|readfiletostring|send_file|sendfile)\b|"
    r"任意文件读取|任意文件下载|文件读取|文件下载",
    re.I,
)

_KEYWORD_PRIMITIVE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "deserialization",
        re.compile(
            r"\b(?:deserializ\w*|unserializ\w*|objectinputstream|readobject|"
            r"readunshared|xmldecoder|xstream|fastjson|yaml\.unsafe_load|yaml\.load|"
            r"pickle\.loads?|jsonpickle|hessian)\b|反序列化",
            re.I,
        ),
    ),
    (
        "code_exec_rce",
        re.compile(
            r"\b(?:rce|remote[_\s-]?code|command[_\s-]?injection|os[_\s-]?command|"
            r"code[_\s-]?injection|code[_\s-]?exec\w*|ssti|template[_\s-]?injection|"
            r"expression[_\s-]?(?:language|injection)|spel|ognl|unsafe[_\s-]?reflection|"
            r"jndi|scriptengine|groovyshell|mvel|runtime\.getruntime|processbuilder|"
            r"os\.system|subprocess\.(?:run|popen|call)|eval\s*\(|invokemethod)\b|"
            r"命令注入|代码执行|远程代码|模板注入|表达式注入|反射执行|反射调用",
            re.I,
        ),
    ),
    (
        "db_write_sqli",
        re.compile(
            r"\b(?:sql[_\s-]?injection|sqli|hql[_\s-]?injection|nosql[_\s-]?injection|"
            r"db[_\s-]?write|mybatis[_\s-]?injection|order[_\s-]?by[_\s-]?injection)\b|"
            r"sql注入",
            re.I,
        ),
    ),
    (
        "file_write",
        _FILE_WRITE_HINT_RE,
    ),
    (
        "file_read_ssrf",
        re.compile(
            r"\b(?:ssrf|server[_\s-]?side[_\s-]?request|xxe|xml[_\s-]?external[_\s-]?entity|"
            r"file[_\s-]?read|file[_\s-]?download|path[_\s-]?traversal|"
            r"directory[_\s-]?traversal|lfi|local[_\s-]?file[_\s-]?inclusion)\b|"
            r"任意文件读取|任意文件下载|路径穿越|目录遍历|服务端请求伪造",
            re.I,
        ),
    ),
    (
        "auth_bypass",
        re.compile(
            r"\b(?:auth[_\s-]?bypass|authentication[_\s-]?bypass|authorization[_\s-]?bypass|"
            r"broken[_\s-]?auth\w*|missing[_\s-]?auth\w*|access[_\s-]?control|idor|"
            r"privilege[_\s-]?escalation|unauthenticated|jwt[_\s-]?bypass|"
            r"session[_\s-]?fixation)\b|认证绕过|鉴权绕过|权限绕过|越权|未授权访问",
            re.I,
        ),
    ),
    (
        "info_leak",
        re.compile(
            r"\b(?:info[_\s-]?leak|information[_\s-]?disclosure|sensitive[_\s-]?data|"
            r"hardcoded[_\s-]?(?:secret|key|credential|password)|cipher[_\s-]?key|"
            r"aes[_\s-]?key|default[_\s-]?key|secret[_\s-]?leak|credential[_\s-]?leak|"
            r"actuator[_\s-]?exposure)\b|信息泄露|敏感信息|硬编码密钥|硬编码凭证|默认密钥",
            re.I,
        ),
    ),
)

_SQL_TABLE_RE = re.compile(
    r"\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]{2,})[`\"'\]]?",
    re.I,
)
_SQL_STOPWORDS = frozenset(
    {
        "select",
        "where",
        "values",
        "dual",
        "set",
        "null",
        "true",
        "false",
        "table",
        "index",
        "view",
        "database",
        "schema",
        "inner",
        "outer",
        "left",
        "right",
        "group",
        "order",
        "having",
        "limit",
        "union",
        "exists",
        "temp",
        "temporary",
        "the",
        "this",
        "that",
        "file",
        "path",
        "request",
        "response",
        "user",
        "input",
    }
)
_KNOWN_TABLE_TOKEN_RE = re.compile(
    r"\b(?:(?:sys|gen|qrtz|quartz|tb|tbl|db|oauth|session|audit)_[a-z0-9_]{2,}|"
    r"[a-z][a-z0-9_]*_(?:table|tables|online|sessions|jobs|configs|records))\b",
    re.I,
)
_NON_TABLE_SUFFIXES = (
    "_input",
    "_param",
    "_params",
    "_arg",
    "_args",
    "_var",
    "_val",
    "_value",
    "_str",
    "_name",
    "_path",
    "_url",
    "_uri",
    "_id",
    "_ids",
    "_key",
    "_keys",
    "_token",
    "_header",
    "_cookie",
    "_file",
    "_dir",
    "_bypass",
    "_leak",
    "_write",
    "_read",
    "_exec",
    "_rce",
    "_sqli",
    "_ssrf",
)
_ENTITY_CLASS_RE = re.compile(
    r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+?)"
    r"(?:Controller|ServiceImpl|Service|Mapper|Dao|Repository|Util|Utils|"
    r"Handler|Manager|Aspect|Filter|Config|Interceptor|Execution|Entity|Model|Dto|Vo)\b"
)
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_CONFIG_HELPER_TOKENS = frozenset(
    {
        "profile",
        "upload",
        "quartz",
        "shiro",
        "rememberme",
        "redis",
        "jndi",
        "ldap",
        "velocity",
        "freemarker",
        "thymeleaf",
        "spel",
        "ognl",
        "fastjson",
        "xstream",
        "mybatis",
        "actuator",
        "scheduler",
        "keystore",
        "minio",
    }
)
_CONFIG_HELPER_RE = re.compile(
    r"(?<![a-z0-9])("
    + "|".join(sorted(_CONFIG_HELPER_TOKENS, key=len, reverse=True))
    + r")(?![a-z0-9])",
    re.I,
)
_CAMEL_HELPER_RE = re.compile(
    r"(?:get|set|load|read|write|save|use|parse|init|create|build|run|exec)?"
    r"(Profile|Upload|Quartz|Shiro|RememberMe|Redis|Jndi|Ldap|Velocity|"
    r"Freemarker|Thymeleaf|Spel|Ognl|Fastjson|Xstream|Mybatis|Actuator|"
    r"Scheduler|Keystore|Minio)(?=[A-Z0-9_(.]|\b)"
)
_STORAGE_PATH_RE = re.compile(
    r"(?<!\w)(/(?:var|tmp|opt|srv|data|uploads?|static|templates|web-inf)"
    r"(?:/[a-z0-9._-]+){1,3})",
    re.I,
)

_GENERIC_DIR_PARTS = frozenset(
    {
        ".",
        "..",
        "src",
        "main",
        "test",
        "tests",
        "java",
        "kotlin",
        "scala",
        "python",
        "py",
        "js",
        "ts",
        "go",
        "php",
        "ruby",
        "resources",
        "app",
        "apps",
        "backend",
        "frontend",
        "server",
        "client",
        "web",
        "api",
        "rest",
        "v1",
        "v2",
        "v3",
        "pkg",
        "packages",
        "lib",
        "libs",
        "internal",
        "cmd",
        "core",
        "common",
        "shared",
        "util",
        "utils",
        "helper",
        "helpers",
        "base",
        "com",
        "org",
        "net",
        "io",
        "cn",
        "gov",
        "edu",
        "controllers",
        "controller",
        "services",
        "service",
        "models",
        "model",
        "routes",
        "route",
        "router",
        "routers",
        "handlers",
        "handler",
        "views",
        "view",
        "dao",
        "mapper",
        "mappers",
        "repository",
        "repositories",
        "entity",
        "entities",
        "domain",
        "dto",
        "vo",
        "config",
        "configs",
        "middleware",
        "middlewares",
        "filter",
        "filters",
        "security",
        "framework",
        "modules",
        "module",
        "components",
        "impl",
        "support",
        "default",
        "example",
        "demo",
        "acme",
        "workers",
        "worker",
        "db",
    }
)

_INLINE_ROUTE_RE = re.compile(
    r"""(?:@(?:Request|Get|Post|Put|Delete|Patch)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["'](/[^"'\s]+)["']"""
    r"""|@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\s*\(\s*["'](/[^"'\s]+)["']"""
    r"""|\b(?:GET|POST|PUT|DELETE|PATCH)\s+(/[a-zA-Z0-9_./{}:-]{2,}))""",
    re.I,
)
_GENERIC_ROUTE_ROOTS = frozenset({"api", "rest", "public", "private", "internal"})
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)
_DYNAMIC_SEG_RE = re.compile(r"^(?::[^/]+|\{[^/]+\}|<[^>]+>|\[[^\]]+\]|\*.*)$")

_PRIMITIVE_LABEL_EN: dict[str, str] = {
    "auth_bypass": "Auth Bypass",
    "info_leak": "Info Leak",
    "file_write": "File Write",
    "file_read_ssrf": "File Read / SSRF",
    "db_write_sqli": "SQLi / DB Write",
    "deserialization": "Deserialization",
    "code_exec_rce": "Code Execution / RCE",
}
_PRIMITIVE_LABEL_ZH: dict[str, str] = {
    "auth_bypass": "认证/鉴权绕过",
    "info_leak": "敏感信息泄露",
    "file_write": "任意文件写入",
    "file_read_ssrf": "文件读取/SSRF",
    "db_write_sqli": "SQL注入/写库",
    "deserialization": "反序列化",
    "code_exec_rce": "代码/命令执行",
}


_RECON_CVE_PACKAGE_PRIMITIVES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "deserialization",
        (
            "pyyaml",
            "snakeyaml",
            "fastjson",
            "jackson-databind",
            "xstream",
            "commons-collections",
            "jsonpickle",
            "js-yaml",
            "serialize-javascript",
        ),
    ),
    (
        "code_exec_rce",
        (
            "log4j",
            "spring-expression",
            "ognl",
            "vm2",
            "jinja2",
            "freemarker",
            "handlebars",
            "ejs",
            "twig",
            "commons-text",
        ),
    ),
    (
        "file_read_ssrf",
        (
            "axios",
            "node-fetch",
            "got",
            "requests",
            "urllib3",
            "aiohttp",
            "guzzle",
            "xmldom",
            "fast-xml-parser",
            "lxml",
        ),
    ),
    (
        "auth_bypass",
        (
            "shiro",
            "pyjwt",
            "jsonwebtoken",
            "python-jose",
            "jwt-go",
            "golang-jwt",
            "nimbus-jose-jwt",
            "spring-security",
        ),
    ),
)
_RECON_ANOMALY_KINDS = frozenset({"sibling_missing_authz", "horizontal_idor_candidate"})


@dataclass(frozen=True)
class _PreparedFinding:
    finding_id: str
    title: str
    primitive: str
    severity: str
    file_path: str | None
    line_start: int | None
    line_end: int | None
    hard_gate_passed: bool
    dynamically_confirmed: bool
    evidence_refs: tuple[str, ...]
    assets: frozenset[str]
    source_kind: str = "finding"
    recon_kind: str | None = None
    evidence_files: frozenset[str] = frozenset()


def _as_dict(item: Any) -> dict[str, Any]:
    if isinstance(item, Mapping):
        return dict(item)
    if hasattr(item, "model_dump"):
        return dict(item.model_dump())
    raise TypeError(f"Unsupported finding item type: {type(item).__name__}")


def _norm_path(path: str | None) -> str | None:
    if not path:
        return None
    clean = str(path).replace("\\", "/").strip().removeprefix("/workspace/").lstrip("./")
    return clean or None


def _norm_severity(value: Any) -> str:
    sev = str(value or "medium").strip().lower()
    return sev if sev in _SEVERITY_RANK else "medium"


def _normalize_cwe(raw: Any) -> str | None:
    if not raw:
        return None
    m = _CWE_RE.search(str(raw))
    return f"CWE-{m.group(1)}" if m else None


def _evidence_steps(raw: dict[str, Any]) -> list[dict[str, Any]]:
    chain = raw.get("evidence_chain") or []
    out: list[dict[str, Any]] = []
    for step in chain:
        if isinstance(step, Mapping):
            out.append(dict(step))
        elif hasattr(step, "model_dump"):
            out.append(dict(step.model_dump()))
    return out


def classify_capability_primitive(finding: Mapping[str, Any]) -> str | None:
    """Deterministically classify a finding into a capability primitive."""
    cwe = _normalize_cwe(finding.get("cwe_id"))
    vuln_type = str(finding.get("vulnerability_type") or "")
    title = str(finding.get("title") or "")
    summary = str(finding.get("summary") or "")
    steps = _evidence_steps(dict(finding))
    sink_steps = [s for s in steps if s.get("role") == "sink"] or steps[-2:]
    sink_text = "\n".join(
        f"{s.get('code_snippet') or ''}\n{s.get('explanation') or ''}" for s in sink_steps
    )
    code_context = str(finding.get("code_context") or "")
    primary_text = f"{vuln_type}\n{title}"
    full_text = f"{primary_text}\n{summary}\n{sink_text}\n{code_context}"

    if cwe in _CWE_PRIMITIVE_MAP:
        return _CWE_PRIMITIVE_MAP[cwe]
    if cwe in _PATH_TRAVERSAL_CWES:
        has_write_primary = bool(_FILE_WRITE_HINT_RE.search(primary_text))
        has_read_primary = bool(_FILE_READ_HINT_RE.search(primary_text))
        if has_write_primary and not has_read_primary:
            return "file_write"
        if has_read_primary and not has_write_primary:
            return "file_read_ssrf"
        if _FILE_WRITE_HINT_RE.search(full_text) and not _FILE_READ_HINT_RE.search(primary_text):
            return "file_write"
        return "file_read_ssrf"

    for text in (primary_text, full_text):
        for primitive, pattern in _KEYWORD_PRIMITIVE_RULES:
            if pattern.search(text):
                return primitive
    return None


def _normalize_route_prefix(raw_path: str | None) -> str | None:
    if not raw_path:
        return None
    path = raw_path.strip().split("?", 1)[0]
    if not path.startswith("/"):
        return None
    segments = [seg.lower() for seg in path.split("/") if seg]
    if not segments:
        return None
    kept: list[str] = []
    for seg in segments:
        if _DYNAMIC_SEG_RE.match(seg):
            break
        kept.append(seg)
        non_generic = [
            s for s in kept if s not in _GENERIC_ROUTE_ROOTS and not _VERSION_SEG_RE.match(s)
        ]
        if len(non_generic) >= 2:
            break
        if len(non_generic) == 1 and len(kept) >= 2:
            break
    non_generic = [
        s for s in kept if s not in _GENERIC_ROUTE_ROOTS and not _VERSION_SEG_RE.match(s)
    ]
    if not non_generic:
        return None
    return "/" + "/".join(kept)


def _extract_module_roots(file_paths: Iterable[str]) -> set[str]:
    roots: set[str] = set()
    for raw_path in file_paths:
        clean = _norm_path(raw_path)
        if not clean:
            continue
        parts = [p.lower() for p in PurePosixPath(clean).parts[:-1]]
        if not parts:
            continue
        # Maven / Gradle module root (e.g. ruoyi-quartz/src/main/java/...)
        if "src" in parts:
            src_idx = parts.index("src")
            if src_idx > 0 and parts[0] not in _GENERIC_DIR_PARTS:
                roots.add(parts[0])
            # Java package root after com/<org>/<module>
            for lang_dir in ("java", "kotlin", "scala"):
                if lang_dir in parts:
                    j_idx = parts.index(lang_dir)
                    pkg_tail = parts[j_idx + 1 :]
                    # Skip TLD + org (e.g. com/ruoyi) when standard 2-segment prefix exists.
                    if len(pkg_tail) >= 3 and pkg_tail[0] in {"com", "org", "net", "io", "cn"}:
                        pkg_root = pkg_tail[2]
                        if pkg_root not in _GENERIC_DIR_PARTS:
                            roots.add(pkg_root)
                    break
        else:
            # First concrete non-generic directory segment.
            for seg in parts:
                if seg not in _GENERIC_DIR_PARTS:
                    roots.add(seg)
                    break
    return roots


def _extract_db_tables(text: str) -> set[str]:
    tables: set[str] = set()
    for match in _SQL_TABLE_RE.finditer(text):
        tok = match.group(1).lower()
        if tok not in _SQL_STOPWORDS and not tok.endswith(_NON_TABLE_SUFFIXES):
            tables.add(tok)
    for match in _KNOWN_TABLE_TOKEN_RE.finditer(text):
        tok = match.group(0).lower()
        if tok not in _SQL_STOPWORDS and not tok.endswith(_NON_TABLE_SUFFIXES):
            tables.add(tok)
    for match in _ENTITY_CLASS_RE.finditer(text):
        stem = match.group(1)
        snake = _CAMEL_BOUNDARY_RE.sub("_", stem).lower()
        if _KNOWN_TABLE_TOKEN_RE.fullmatch(snake) and not snake.endswith(_NON_TABLE_SUFFIXES):
            tables.add(snake)
    return tables


def _extract_config_helpers(text: str) -> set[str]:
    helpers: set[str] = set()
    for match in _CONFIG_HELPER_RE.finditer(text):
        helpers.add(match.group(1).lower())
    for match in _CAMEL_HELPER_RE.finditer(text):
        helpers.add(match.group(1).lower())
    for match in _STORAGE_PATH_RE.finditer(text):
        helpers.add(match.group(1).lower().rstrip("/"))
    return helpers


def _extract_route_prefixes(
    finding: Mapping[str, Any],
    steps: list[dict[str, Any]],
    text: str,
    route_matrix: list[dict[str, Any]] | None,
) -> set[str]:
    prefixes: set[str] = set()
    for match in _INLINE_ROUTE_RE.finditer(text):
        raw_route = next((g for g in match.groups() if g), None)
        if prefix := _normalize_route_prefix(raw_route):
            prefixes.add(prefix)

    if route_matrix:
        f_files: set[str] = set()
        f_lines_by_file: dict[str, set[int]] = {}
        primary_file = _norm_path(finding.get("file_path"))
        if primary_file:
            f_files.add(primary_file)
            if finding.get("line_start"):
                f_lines_by_file.setdefault(primary_file, set()).add(int(finding["line_start"]))
        for step in steps:
            sp = _norm_path(step.get("file_path"))
            if sp:
                f_files.add(sp)
                if step.get("line_start"):
                    f_lines_by_file.setdefault(sp, set()).add(int(step["line_start"]))
        f_symbols = {
            str(s).strip().lower()
            for s in (
                finding.get("symbol_name"),
                *(st.get("symbol") for st in steps),
            )
            if s
        }
        for route in route_matrix:
            if not isinstance(route, Mapping):
                continue
            r_file = _norm_path(route.get("file_path"))
            if not r_file or r_file not in f_files:
                continue
            r_line = int(route.get("line") or 0)
            r_handler = str(route.get("handler") or route.get("symbol") or "").strip().lower()
            lines = f_lines_by_file.get(r_file, set())
            line_near = any(abs(r_line - ln) <= 15 for ln in lines) if (r_line and lines) else False
            handler_match = bool(
                r_handler and any(sym in r_handler or r_handler in sym for sym in f_symbols)
            )
            if line_near or handler_match or not lines:
                raw_path = route.get("path")
                if not raw_path and isinstance(route.get("symbol"), str) and " " in route["symbol"]:
                    raw_path = route["symbol"].split(" ", 1)[1]
                if prefix := _normalize_route_prefix(str(raw_path or "")):
                    prefixes.add(prefix)
    return prefixes


def extract_shared_assets(
    finding: Mapping[str, Any],
    *,
    route_matrix: list[dict[str, Any]] | None = None,
) -> set[str]:
    """Extract normalized lowercase shared-asset/context tokens for a finding."""
    steps = _evidence_steps(dict(finding))
    file_paths: list[str] = []
    if fp := _norm_path(finding.get("file_path")):
        file_paths.append(fp)
    for step in steps:
        if sp := _norm_path(step.get("file_path")):
            file_paths.append(sp)

    preconditions = finding.get("attack_preconditions")
    if isinstance(preconditions, list):
        precond_text = "\n".join(str(p) for p in preconditions)
    else:
        precond_text = str(preconditions or "")

    text_parts = [
        str(finding.get("title") or ""),
        str(finding.get("summary") or ""),
        str(finding.get("symbol_name") or ""),
        str(finding.get("code_context") or ""),
        str(finding.get("poc_script") or ""),
        precond_text,
        *file_paths,
        *(str(s.get("symbol") or "") for s in steps),
        *(str(s.get("code_snippet") or "") for s in steps),
        *(str(s.get("explanation") or "") for s in steps),
    ]
    blob = "\n".join(p for p in text_parts if p)

    assets: set[str] = set()
    assets.update(_extract_db_tables(blob))
    assets.update(_extract_config_helpers(blob))
    assets.update(_extract_module_roots(file_paths))
    assets.update(_extract_route_prefixes(finding, steps, blob, route_matrix))
    return assets


def _evidence_refs(finding: Mapping[str, Any], steps: list[dict[str, Any]]) -> tuple[str, ...]:
    refs: list[str] = []
    seen: set[str] = set()
    for step in steps:
        fp = _norm_path(step.get("file_path"))
        ln = step.get("line_start")
        if fp and ln is not None:
            ref = f"{fp}:{int(ln)}"
            if ref not in seen:
                seen.add(ref)
                refs.append(ref)
    if not refs:
        fp = _norm_path(finding.get("file_path"))
        ln = finding.get("line_start")
        if fp:
            refs.append(f"{fp}:{int(ln)}" if ln is not None else fp)
    return tuple(refs)


def _is_same_location(a: _PreparedFinding, b: _PreparedFinding) -> bool:
    if a.finding_id == b.finding_id:
        return True
    if not a.file_path or not b.file_path or a.file_path != b.file_path:
        return False
    if a.line_start is None or b.line_start is None:
        return False
    a_end = a.line_end if a.line_end is not None else a.line_start
    b_end = b.line_end if b.line_end is not None else b.line_start
    return a.line_start <= b_end and b.line_start <= a_end


def _deduplicate_findings(items: list[_PreparedFinding]) -> list[_PreparedFinding]:
    ranked = sorted(
        items,
        key=lambda f: (
            -int(f.source_kind == "finding"),
            -int(f.dynamically_confirmed),
            -int(f.hard_gate_passed),
            -_SEVERITY_RANK.get(f.severity, 0),
            f.finding_id,
        ),
    )
    kept: list[_PreparedFinding] = []
    for item in ranked:
        if any(_is_same_location(item, prev) for prev in kept):
            continue
        kept.append(item)
    return sorted(kept, key=lambda f: f.finding_id)


def _parse_evidence_ref(raw_ref: Any) -> tuple[str | None, int | None]:
    text = str(raw_ref or "").strip()
    if not text:
        return None, None
    if ":" in text:
        maybe_path, maybe_line = text.rsplit(":", 1)
        if maybe_line.isdigit():
            return _norm_path(maybe_path), int(maybe_line)
    return _norm_path(text), None


def _classify_cve_primitive(cve: Mapping[str, Any]) -> str | None:
    package = str(cve.get("package") or "")
    summary = str(cve.get("summary") or "")
    blob = f"{package}\n{summary}"

    for raw_cwe in cve.get("cwe_ids") or ():
        cwe = _normalize_cwe(raw_cwe)
        if not cwe:
            continue
        if cwe in _CWE_PRIMITIVE_MAP:
            return _CWE_PRIMITIVE_MAP[cwe]
        if cwe in _PATH_TRAVERSAL_CWES:
            if _FILE_WRITE_HINT_RE.search(blob) and not _FILE_READ_HINT_RE.search(blob):
                return "file_write"
            return "file_read_ssrf"

    for primitive, pattern in _KEYWORD_PRIMITIVE_RULES:
        if pattern.search(blob):
            return primitive

    pkg_lower = package.lower()
    for primitive, tokens in _RECON_CVE_PACKAGE_PRIMITIVES:
        if any(tok in pkg_lower for tok in tokens):
            return primitive
    return None


def _build_effective_route_matrix(
    route_matrix: list[dict[str, Any]] | None,
    recon_model: Mapping[str, Any] | None,
) -> list[dict[str, Any]] | None:
    if recon_model is None:
        return route_matrix
    merged: list[dict[str, Any]] = list(route_matrix or ())
    seen: set[tuple[str, int, str]] = {
        (_norm_path(r.get("file_path")) or "", int(r.get("line") or 0), str(r.get("path") or ""))
        for r in merged
        if isinstance(r, Mapping)
    }

    def _add_route(fp: Any, line: Any, path: Any, symbol: Any = "") -> None:
        norm_fp = _norm_path(fp)
        clean_path = str(path or "").strip()
        if not norm_fp or not clean_path.startswith("/"):
            return
        ln = int(line or 0)
        key = (norm_fp, ln, clean_path)
        if key in seen:
            return
        seen.add(key)
        merged.append(
            {
                "file_path": norm_fp,
                "line": ln,
                "path": clean_path,
                "symbol": str(symbol or clean_path),
            }
        )

    for ep in recon_model.get("entrypoints") or ():
        if not isinstance(ep, Mapping) or ep.get("kind") != "route":
            continue
        sym = str(ep.get("symbol") or "")
        path = sym.split(" ", 1)[1] if " " in sym else sym
        _add_route(ep.get("file_path"), ep.get("line"), path, sym)

    for bucket in ("route_anomalies", "business_logic_anomalies"):
        for item in recon_model.get(bucket) or ():
            if not isinstance(item, Mapping):
                continue
            _add_route(item.get("file_path"), item.get("line"), item.get("path"))

    return merged or None


def _prepare_recon_nodes(
    recon_model: Mapping[str, Any],
    effective_route_matrix: list[dict[str, Any]] | None,
) -> list[_PreparedFinding]:
    """Build read-only context nodes from reachable high/critical CVEs and authz/IDOR anomalies."""
    nodes: list[_PreparedFinding] = []
    seen_ids: set[str] = set()

    # 1. Reachable high/critical CVEs with concrete file:line evidence.
    for idx, raw_cve in enumerate(recon_model.get("dependency_cves") or (), 1):
        if not isinstance(raw_cve, Mapping):
            continue
        if str(raw_cve.get("reachability") or "").strip().lower() != "reachable":
            continue
        sev = _norm_severity(raw_cve.get("severity"))
        if sev not in {"high", "critical"}:
            continue
        primitive = _classify_cve_primitive(raw_cve)
        if primitive is None:
            continue

        parsed_refs: list[tuple[str, int | None]] = []
        for raw_ref in raw_cve.get("reachability_evidence") or ():
            fp, ln = _parse_evidence_ref(raw_ref)
            if fp:
                parsed_refs.append((fp, ln))
        if not parsed_refs:
            continue

        primary_fp, primary_ln = parsed_refs[0]
        ev_refs = tuple(
            dict.fromkeys(f"{fp}:{ln}" if ln is not None else fp for fp, ln in parsed_refs)
        )
        ev_files = frozenset(fp for fp, _ in parsed_refs)
        cve_id = str(raw_cve.get("id") or f"cve-{idx}").strip()
        pkg = str(raw_cve.get("package") or "dependency").strip()
        fid = f"sca:{cve_id}"
        if fid in seen_ids:
            fid = f"sca:{cve_id}:{idx}"
        seen_ids.add(fid)

        summary = str(raw_cve.get("summary") or "")
        reason = str(raw_cve.get("reachability_reason") or "")
        synthetic = {
            "title": f"Reachable {cve_id} in {pkg}",
            "summary": f"{summary}\n{reason}".strip(),
            "file_path": primary_fp,
            "line_start": primary_ln,
            "evidence_chain": [
                {"file_path": fp, "line_start": ln} for fp, ln in parsed_refs if ln is not None
            ],
        }
        assets = extract_shared_assets(synthetic, route_matrix=effective_route_matrix)
        nodes.append(
            _PreparedFinding(
                finding_id=fid,
                title=f"Reachable {cve_id} ({pkg})",
                primitive=primitive,
                severity=sev,
                file_path=primary_fp,
                line_start=primary_ln,
                line_end=primary_ln,
                hard_gate_passed=False,
                dynamically_confirmed=False,
                evidence_refs=ev_refs,
                assets=frozenset(assets),
                source_kind="recon_cve",
                recon_kind="reachable_cve",
                evidence_files=ev_files,
            )
        )

    # 2. Sibling missing-authz and horizontal IDOR anomalies.
    for idx, raw_anom in enumerate(recon_model.get("business_logic_anomalies") or (), 1):
        if not isinstance(raw_anom, Mapping):
            continue
        kind = str(raw_anom.get("kind") or "").strip().lower()
        if kind not in _RECON_ANOMALY_KINDS:
            continue
        fp = _norm_path(raw_anom.get("file_path"))
        if not fp:
            continue
        ln = int(raw_anom["line"]) if raw_anom.get("line") is not None else None
        aid = str(raw_anom.get("anomaly_id") or f"bla-{idx:03d}").strip()
        fid = f"recon:{aid}"
        if fid in seen_ids:
            fid = f"recon:{aid}:{idx}"
        seen_ids.add(fid)

        method = str(raw_anom.get("method") or "ANY").upper()
        route_path = str(raw_anom.get("path") or "").strip()
        evidence = str(raw_anom.get("evidence") or "")
        synthetic = {
            "title": f"{kind} on {method} {route_path}".strip(),
            "summary": f"{method} {route_path}\n{evidence}".strip(),
            "file_path": fp,
            "line_start": ln,
        }
        assets = extract_shared_assets(synthetic, route_matrix=effective_route_matrix)
        if prefix := _normalize_route_prefix(route_path):
            assets.add(prefix)
        ev_refs = (f"{fp}:{ln}",) if ln is not None else (fp,)
        nodes.append(
            _PreparedFinding(
                finding_id=fid,
                title=f"{kind}: {method} {route_path}".strip(),
                primitive="auth_bypass",
                severity=_norm_severity(raw_anom.get("severity") or "medium"),
                file_path=fp,
                line_start=ln,
                line_end=ln,
                hard_gate_passed=False,
                dynamically_confirmed=False,
                evidence_refs=ev_refs,
                assets=frozenset(assets),
                source_kind="recon_anomaly",
                recon_kind=kind,
                evidence_files=frozenset({fp}),
            )
        )

    return nodes


def _compute_composite_severity(
    nodes: tuple[_PreparedFinding, ...],
    chain_confidence: str,
) -> str:
    max_rank = max((_SEVERITY_RANK.get(n.severity, 1) for n in nodes), default=1)
    max_rank = max(1, min(4, max_rank))
    if chain_confidence == "candidate":
        return _RANK_TO_SEVERITY[max_rank]
    terminal = nodes[-1].primitive
    if terminal in {"code_exec_rce", "deserialization"}:
        return "critical"
    if nodes[0].primitive == "auth_bypass" or terminal == "auth_bypass":
        return _RANK_TO_SEVERITY[max(3, min(4, max_rank + 1))]
    return _RANK_TO_SEVERITY[min(4, max(max_rank, 2))]


def _build_chain_text(
    nodes: tuple[_PreparedFinding, ...],
    chain_confidence: str,
    shared_assets: list[str],
    unlinked_pairs: list[tuple[_PreparedFinding, _PreparedFinding]],
    ungrounded_ids: list[str],
    *,
    zh: bool,
) -> tuple[str, str, list[str]]:
    labels = _PRIMITIVE_LABEL_ZH if zh else _PRIMITIVE_LABEL_EN
    title = " → ".join(labels.get(n.primitive, n.primitive) for n in nodes)

    assumptions: list[str] = []
    if unlinked_pairs:
        for src, dst in unlinked_pairs:
            if zh:
                assumptions.append(
                    f"步骤 {src.finding_id}（{labels.get(src.primitive, src.primitive)}）与 "
                    f"{dst.finding_id}（{labels.get(dst.primitive, dst.primitive)}）之间缺少共享数据表、"
                    "存储路径或路由上下文的静态证据，需人工确认前序产出可到达后续触发点。"
                )
            else:
                assumptions.append(
                    f"No deterministic shared table, storage path, module, or route evidence links "
                    f"{src.finding_id} ({src.primitive}) to {dst.finding_id} ({dst.primitive}); "
                    "runtime reachability between steps must be verified manually."
                )
    if ungrounded_ids:
        joined = ", ".join(ungrounded_ids)
        if zh:
            assumptions.append(f"组成漏洞 {joined} 未全部通过静态硬门控校验，链条仍为候选推演。")
        else:
            assumptions.append(
                f"Constituent finding(s) {joined} have not all passed static hard-gate validation."
            )

    has_recon = any(n.source_kind != "finding" for n in nodes)
    has_real_finding = any(n.source_kind == "finding" for n in nodes)
    idor_nodes = [n.finding_id for n in nodes if n.recon_kind == "horizontal_idor_candidate"]
    recon_nodes = [n.finding_id for n in nodes if n.source_kind != "finding"]

    if chain_confidence == "candidate":
        if idor_nodes:
            joined = ", ".join(idor_nodes)
            if zh:
                assumptions.append(
                    f"节点 {joined} 为基于静态启发式的水平越权候选（horizontal_idor_candidate），"
                    "需人工确认下游服务或中间件是否已实施对象归属/租户隔离校验。"
                )
            else:
                assumptions.append(
                    f"Node(s) {joined} are static horizontal_idor_candidate heuristics; "
                    "verify that downstream services or middleware do not enforce object ownership."
                )
        if has_recon and not has_real_finding:
            joined = ", ".join(recon_nodes)
            if zh:
                assumptions.append(
                    f"该链条仅由 Phase 0 静态侦察上下文（{joined}）关联构成，尚未经端到端漏洞验证确认。"
                )
            else:
                assumptions.append(
                    f"This chain correlates Phase 0 static recon context ({joined}) without an "
                    "end-to-end verified finding; runtime exploitability must be confirmed."
                )
        if not assumptions:
            if zh:
                assumptions.append("链条包含静态侦察推断节点，跨步骤可达性与利用前置条件仍需验证。")
            else:
                assumptions.append(
                    "Chain incorporates static recon context; cross-step exploitability and "
                    "runtime preconditions must be verified."
                )

    step_phrases = [f"{n.finding_id} ({n.title})" if n.title else n.finding_id for n in nodes]
    if zh:
        chain_desc = " -> ".join(step_phrases)
        if chain_confidence == "confirmed":
            narrative = (
                f"高置信组合攻击链：{chain_desc}。所有节点均已通过动态验证，"
                f"且相邻步骤通过共享资产（{', '.join(shared_assets)}）建立确定性关联。"
            )
        elif chain_confidence == "supported":
            if has_recon:
                narrative = (
                    f"静态证据支撑的组合攻击链（含 Phase 0 可达组件/鉴权异常上下文）：{chain_desc}。"
                    f"相邻步骤共享确定性上下文资产（{', '.join(shared_assets)}）。"
                )
            else:
                narrative = (
                    f"静态证据支撑的组合攻击链：{chain_desc}。所有节点均通过硬门控校验，"
                    f"且相邻步骤共享上下文资产（{', '.join(shared_assets)}）。"
                )
        else:
            narrative = (
                f"候选能力组合链（待验证）：{chain_desc}。各节点在能力原语上可衔接，"
                "但存在未完全证实的关联或侦察假设，仅作为人工复核优先级线索。"
            )
    else:
        chain_desc = " -> ".join(step_phrases)
        if chain_confidence == "confirmed":
            narrative = (
                f"Confirmed multi-hop attack chain: {chain_desc}. All constituent findings are "
                f"dynamically verified and every adjacent hop is linked by shared assets ({', '.join(shared_assets)})."
            )
        elif chain_confidence == "supported":
            if has_recon:
                narrative = (
                    f"Statically supported multi-hop attack chain (with grounded Phase 0 recon context): "
                    f"{chain_desc}. Every adjacent hop shares deterministic module/route/file evidence "
                    f"({', '.join(shared_assets)})."
                )
            else:
                narrative = (
                    f"Statically supported multi-hop attack chain: {chain_desc}. All constituent findings "
                    f"passed hard-gate grounding and every adjacent hop shares deterministic assets ({', '.join(shared_assets)})."
                )
        else:
            narrative = (
                f"Candidate capability-compatible chain (unproven linkage): {chain_desc}. "
                "Steps match producer-to-consumer capability transitions within the same repository "
                "but retain unproven linkage or static recon assumptions."
            )
    return title, narrative, assumptions


def _is_truth_contradicted(data: Mapping[str, Any]) -> bool:
    if data.get("truth_contradicted") is True:
        return True
    meta = data.get("finding_metadata")
    return isinstance(meta, Mapping) and (
        bool(meta.get("truth_conflicts")) or meta.get("truth_contradicted") is True
    )


def is_chain_live_confirmed(chain: Mapping[str, Any]) -> bool:
    """Return True only when a chain has explicit live confirmation."""
    return bool(
        chain.get("live_verified") is True and chain.get("verification_status") == "confirmed"
    )


def compose_attack_chains(
    findings: Iterable[Any],
    *,
    route_matrix: list[dict[str, Any]] | None = None,
    recon_model: dict[str, Any] | None = None,
    output_language: str | None = None,
    max_chains: int = 12,
) -> list[dict[str, Any]]:
    """Deterministically compose 2-to-3-hop cross-finding attack chains.

    Accepts CandidateFinding models or plain dicts, plus optional ``recon_model``
    context (reachable high/critical CVEs and sibling authz / IDOR anomalies).
    Never mutates input items or finding severities.
    """
    if max_chains <= 0:
        return []

    effective_route_matrix = _build_effective_route_matrix(route_matrix, recon_model)

    prepared: list[_PreparedFinding] = []
    for raw_item in findings:
        data = _as_dict(raw_item)
        if str(data.get("critic_verdict") or "").strip().lower() == "rejected_fp":
            continue
        tier = str(data.get("verification_tier") or "unverified").strip().lower()
        if tier == "unreproducible" or _is_truth_contradicted(data):
            continue
        fid = str(data.get("finding_id") or "").strip()
        if not fid:
            continue
        primitive = classify_capability_primitive(data)
        if primitive is None:
            continue
        steps = _evidence_steps(data)
        v_status = str(data.get("verification_status") or "").strip().lower()
        fp = _norm_path(data.get("file_path"))
        ev_files = {p for p in (fp, *(_norm_path(st.get("file_path")) for st in steps)) if p}
        prepared.append(
            _PreparedFinding(
                finding_id=fid,
                title=str(data.get("title") or fid),
                primitive=primitive,
                severity=_norm_severity(data.get("severity")),
                file_path=fp,
                line_start=int(data["line_start"]) if data.get("line_start") is not None else None,
                line_end=int(data["line_end"]) if data.get("line_end") is not None else None,
                hard_gate_passed=bool(data.get("hard_gate_passed")),
                dynamically_confirmed=(
                    tier in _DYNAMIC_TIERS and v_status in {"confirmed", "live_confirmed"}
                ),
                evidence_refs=_evidence_refs(data, steps),
                assets=frozenset(extract_shared_assets(data, route_matrix=effective_route_matrix)),
                source_kind="finding",
                recon_kind=None,
                evidence_files=frozenset(ev_files),
            )
        )

    if isinstance(recon_model, Mapping):
        prepared.extend(_prepare_recon_nodes(recon_model, effective_route_matrix))

    nodes = _deduplicate_findings(prepared)
    if len(nodes) < 2:
        return []

    # Build directed capability-compatible edges between distinct non-duplicate nodes.
    outgoing: dict[str, list[tuple[_PreparedFinding, frozenset[str]]]] = {
        n.finding_id: [] for n in nodes
    }
    for src in nodes:
        allowed = _TRANSITIONS.get(src.primitive, ())
        if not allowed:
            continue
        for dst in nodes:
            if dst.primitive not in allowed or _is_same_location(src, dst):
                continue
            shared = src.assets & dst.assets
            involves_recon = src.source_kind != "finding" or dst.source_kind != "finding"
            if involves_recon:
                shared_files = src.evidence_files & dst.evidence_files
                if shared_files:
                    shared = shared | shared_files
                # Recon context nodes participate ONLY when deterministic module/route/file evidence overlaps.
                if not shared:
                    continue
            outgoing[src.finding_id].append((dst, shared))

    def _evaluate(
        chain_nodes: tuple[_PreparedFinding, ...],
        pair_shared: tuple[frozenset[str], ...],
    ) -> tuple[str, list[str], list[tuple[_PreparedFinding, _PreparedFinding]], list[str]]:
        all_linked = all(bool(s) for s in pair_shared)
        unlinked = [
            (chain_nodes[i], chain_nodes[i + 1])
            for i, shared in enumerate(pair_shared)
            if not shared
        ]
        has_recon = any(n.source_kind != "finding" for n in chain_nodes)
        if not has_recon:
            all_dynamic = all(n.dynamically_confirmed for n in chain_nodes)
            all_hard_gate = all(n.hard_gate_passed for n in chain_nodes)
            if all_linked and all_dynamic:
                confidence = "confirmed"
                ungrounded: list[str] = []
            elif all_linked and all_hard_gate:
                confidence = "supported"
                ungrounded = []
            else:
                confidence = "candidate"
                ungrounded = [n.finding_id for n in chain_nodes if not n.hard_gate_passed]
        else:
            has_real_finding = any(n.source_kind == "finding" for n in chain_nodes)
            all_real_hard_gate = all(
                n.hard_gate_passed for n in chain_nodes if n.source_kind == "finding"
            )
            all_recon_grounded = all(
                bool(n.evidence_refs) for n in chain_nodes if n.source_kind != "finding"
            )
            has_heuristic_idor = any(
                n.recon_kind == "horizontal_idor_candidate" for n in chain_nodes
            )
            if (
                all_linked
                and has_real_finding
                and all_real_hard_gate
                and all_recon_grounded
                and not has_heuristic_idor
            ):
                confidence = "supported"
                ungrounded = []
            else:
                confidence = "candidate"
                ungrounded = [
                    n.finding_id
                    for n in chain_nodes
                    if n.source_kind == "finding" and not n.hard_gate_passed
                ]
        merged_shared = sorted(set().union(*pair_shared)) if pair_shared else []
        return confidence, merged_shared, unlinked, ungrounded

    # Collect 2-hop and 3-hop candidate tuples.
    raw_2hop: list[
        tuple[tuple[_PreparedFinding, _PreparedFinding], tuple[frozenset[str], ...]]
    ] = []
    raw_3hop: list[
        tuple[
            tuple[_PreparedFinding, _PreparedFinding, _PreparedFinding],
            tuple[frozenset[str], frozenset[str]],
        ]
    ] = []

    for a in nodes:
        for b, shared_ab in outgoing[a.finding_id]:
            raw_2hop.append(((a, b), (shared_ab,)))
            for c, shared_bc in outgoing[b.finding_id]:
                if (
                    c.primitive in {a.primitive, b.primitive}
                    or _is_same_location(a, c)
                    or _is_same_location(b, c)
                ):
                    continue
                raw_3hop.append(((a, b, c), (shared_ab, shared_bc)))

    zh = is_chinese_output(output_language)

    # Evaluate 3-hop chains first so strictly subsumed 2-hop sub-chains can be suppressed.
    evaluated_3hop: list[
        tuple[tuple[_PreparedFinding, ...], str, str, list[str], list[Any], list[str]]
    ] = []
    subsumed_2hop: dict[tuple[str, str], int] = {}
    for triple, pairs in raw_3hop:
        conf, eval_shared, unlinked, ungrounded = _evaluate(triple, pairs)
        comp_sev = _compute_composite_severity(triple, conf)
        if comp_sev in {"high", "critical"} and any(n.severity in {"low", "info"} for n in triple):
            continue
        evaluated_3hop.append((triple, conf, comp_sev, eval_shared, unlinked, ungrounded))
        rank = _CONFIDENCE_RANK[conf]
        for pair_ids in (
            (triple[0].finding_id, triple[1].finding_id),
            (triple[1].finding_id, triple[2].finding_id),
            (triple[0].finding_id, triple[2].finding_id),
        ):
            if rank > subsumed_2hop.get(pair_ids, 0):
                subsumed_2hop[pair_ids] = rank

    evaluated_all: list[
        tuple[tuple[_PreparedFinding, ...], str, str, list[str], list[Any], list[str]]
    ] = list(evaluated_3hop)
    for pair_nodes, pair_sets in raw_2hop:
        conf, eval_shared, unlinked, ungrounded = _evaluate(pair_nodes, pair_sets)
        comp_sev = _compute_composite_severity(pair_nodes, conf)
        if comp_sev in {"high", "critical"} and any(
            n.severity in {"low", "info"} for n in pair_nodes
        ):
            continue
        key = (pair_nodes[0].finding_id, pair_nodes[1].finding_id)
        if subsumed_2hop.get(key, 0) >= _CONFIDENCE_RANK[conf]:
            continue
        evaluated_all.append((pair_nodes, conf, comp_sev, eval_shared, unlinked, ungrounded))

    built: list[dict[str, Any]] = []
    for (
        chain_nodes,
        conf,
        comp_sev,
        shared_assets,
        unlinked_pairs,
        ungrounded_ids,
    ) in evaluated_all:
        title, narrative, assumptions = _build_chain_text(
            chain_nodes,
            conf,
            shared_assets,
            unlinked_pairs,
            ungrounded_ids,
            zh=zh,
        )
        built.append(
            {
                "chain_id": "",
                "title": title,
                "chain_confidence": conf,
                "confidence": "hypothesis",
                "verification_status": "static_hypothesis",
                "live_verified": False,
                "composite_severity": comp_sev,
                "primitives": [n.primitive for n in chain_nodes],
                "finding_ids": [n.finding_id for n in chain_nodes],
                "steps": [
                    {
                        "step": idx,
                        "finding_id": n.finding_id,
                        "title": n.title,
                        "primitive": n.primitive,
                        "severity": n.severity,
                        "file_path": n.file_path,
                        "line_start": n.line_start,
                        "evidence_refs": list(n.evidence_refs),
                        **({"source_kind": n.source_kind} if n.source_kind != "finding" else {}),
                    }
                    for idx, n in enumerate(chain_nodes, 1)
                ],
                "shared_assets": shared_assets,
                "unproven_assumptions": assumptions,
                "narrative": narrative,
            }
        )

    built.sort(
        key=lambda item: (
            -_CONFIDENCE_RANK[item["chain_confidence"]],
            -_SEVERITY_RANK[item["composite_severity"]],
            -len(item["steps"]),
            -len(item["shared_assets"]),
            tuple(item["finding_ids"]),
        )
    )

    top = built[:max_chains]
    for idx, chain_item in enumerate(top, 1):
        chain_item["chain_id"] = f"comp-{idx:03d}"
    return top


__all__ = [
    "classify_capability_primitive",
    "compose_attack_chains",
    "extract_shared_assets",
    "is_chain_live_confirmed",
]
