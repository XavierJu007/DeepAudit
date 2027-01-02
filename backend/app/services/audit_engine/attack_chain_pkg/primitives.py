"""Deterministic capability primitive classification for findings and CVEs."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from . import _ac_attr
from .models import _evidence_steps, _normalize_cwe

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


def classify_capability_primitive(finding: Mapping[str, Any]) -> str | None:
    """Deterministically classify a finding into a capability primitive."""
    normalize_cwe_fn: Callable[[Any], str | None] = _ac_attr("_normalize_cwe", _normalize_cwe)
    evidence_steps_fn: Callable[[dict[str, Any]], list[dict[str, Any]]] = _ac_attr(
        "_evidence_steps", _evidence_steps
    )
    cwe_map: dict[str, str] = _ac_attr("_CWE_PRIMITIVE_MAP", _CWE_PRIMITIVE_MAP)
    path_traversal_cwes: frozenset[str] = _ac_attr("_PATH_TRAVERSAL_CWES", _PATH_TRAVERSAL_CWES)
    file_write_re: re.Pattern[str] = _ac_attr("_FILE_WRITE_HINT_RE", _FILE_WRITE_HINT_RE)
    file_read_re: re.Pattern[str] = _ac_attr("_FILE_READ_HINT_RE", _FILE_READ_HINT_RE)
    keyword_rules: tuple[tuple[str, re.Pattern[str]], ...] = _ac_attr(
        "_KEYWORD_PRIMITIVE_RULES", _KEYWORD_PRIMITIVE_RULES
    )

    cwe = normalize_cwe_fn(finding.get("cwe_id"))
    vuln_type = str(finding.get("vulnerability_type") or "")
    title = str(finding.get("title") or "")
    summary = str(finding.get("summary") or "")
    steps = evidence_steps_fn(dict(finding))
    sink_steps = [s for s in steps if s.get("role") == "sink"] or steps[-2:]
    sink_text = "\n".join(
        f"{s.get('code_snippet') or ''}\n{s.get('explanation') or ''}" for s in sink_steps
    )
    code_context = str(finding.get("code_context") or "")
    primary_text = f"{vuln_type}\n{title}"
    full_text = f"{primary_text}\n{summary}\n{sink_text}\n{code_context}"

    if cwe in cwe_map:
        return cwe_map[cwe]
    if cwe in path_traversal_cwes:
        has_write_primary = bool(file_write_re.search(primary_text))
        has_read_primary = bool(file_read_re.search(primary_text))
        if has_write_primary and not has_read_primary:
            return "file_write"
        if has_read_primary and not has_write_primary:
            return "file_read_ssrf"
        if file_write_re.search(full_text) and not file_read_re.search(primary_text):
            return "file_write"
        return "file_read_ssrf"

    for text in (primary_text, full_text):
        for primitive, pattern in keyword_rules:
            if pattern.search(text):
                return primitive
    return None


def _classify_cve_primitive(cve: Mapping[str, Any]) -> str | None:
    normalize_cwe_fn: Callable[[Any], str | None] = _ac_attr("_normalize_cwe", _normalize_cwe)
    cwe_map: dict[str, str] = _ac_attr("_CWE_PRIMITIVE_MAP", _CWE_PRIMITIVE_MAP)
    path_traversal_cwes: frozenset[str] = _ac_attr("_PATH_TRAVERSAL_CWES", _PATH_TRAVERSAL_CWES)
    file_write_re: re.Pattern[str] = _ac_attr("_FILE_WRITE_HINT_RE", _FILE_WRITE_HINT_RE)
    file_read_re: re.Pattern[str] = _ac_attr("_FILE_READ_HINT_RE", _FILE_READ_HINT_RE)
    keyword_rules: tuple[tuple[str, re.Pattern[str]], ...] = _ac_attr(
        "_KEYWORD_PRIMITIVE_RULES", _KEYWORD_PRIMITIVE_RULES
    )
    cve_pkg_rules: tuple[tuple[str, tuple[str, ...]], ...] = _ac_attr(
        "_RECON_CVE_PACKAGE_PRIMITIVES", _RECON_CVE_PACKAGE_PRIMITIVES
    )

    package = str(cve.get("package") or "")
    summary = str(cve.get("summary") or "")
    blob = f"{package}\n{summary}"

    for raw_cwe in cve.get("cwe_ids") or ():
        cwe = normalize_cwe_fn(raw_cwe)
        if not cwe:
            continue
        if cwe in cwe_map:
            return cwe_map[cwe]
        if cwe in path_traversal_cwes:
            if file_write_re.search(blob) and not file_read_re.search(blob):
                return "file_write"
            return "file_read_ssrf"

    for primitive, pattern in keyword_rules:
        if pattern.search(blob):
            return primitive

    pkg_lower = package.lower()
    for primitive, tokens in cve_pkg_rules:
        if any(tok in pkg_lower for tok in tokens):
            return primitive
    return None


__all__ = [
    "_CWE_PRIMITIVE_MAP",
    "_FILE_READ_HINT_RE",
    "_FILE_WRITE_HINT_RE",
    "_KEYWORD_PRIMITIVE_RULES",
    "_PATH_TRAVERSAL_CWES",
    "_RECON_CVE_PACKAGE_PRIMITIVES",
    "_classify_cve_primitive",
    "classify_capability_primitive",
]
