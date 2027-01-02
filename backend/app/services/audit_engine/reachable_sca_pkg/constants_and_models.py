"""Shared constants, data models, regex patterns, and safe file/path helpers for Reachable SCA."""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from app.services.audit_engine.vuln_db.scanner import (
    _SKIP_DIRS as _BASE_SKIP_DIRS,
)
from app.services.audit_engine.vuln_db.scanner import (
    _TEST_DIR_PARTS as _BASE_TEST_DIR_PARTS,
)
from app.services.audit_engine.vuln_db.scanner import (
    _is_test_path as _base_is_test_path,
)
from app.services.audit_engine.vuln_db.scanner import (
    _normalize_pkg as _normalize_pkg,
)

_MAX_SOURCE_FILES = 5000
_MAX_SOURCE_BYTES = 512 * 1024
_MAX_MANIFEST_FILES = 200
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_EVIDENCE_REFS = 8

_EXTRA_TEST_DIR_PARTS = frozenset({"e2e"})
_TEST_DIR_PARTS = _BASE_TEST_DIR_PARTS | _EXTRA_TEST_DIR_PARTS
_SKIP_DIRS = _BASE_SKIP_DIRS | _TEST_DIR_PARTS | frozenset({"vendor", ".nuxt"})
_EXTRA_TEST_FILE_RE = re.compile(r"(?:Tests?\.kt$|^conftest\.py$)", re.I)

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".vue": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
    ".php": "php",
    ".phtml": "php",
    ".rs": "rust",
}

_ECOSYSTEM_LANGS: dict[str, frozenset[str]] = {
    "pypi": frozenset({"python"}),
    "npm": frozenset({"javascript", "typescript"}),
    "maven": frozenset({"java", "kotlin"}),
    "go": frozenset({"go"}),
    "packagist": frozenset({"php"}),
    "crates.io": frozenset({"rust"}),
}

_PYPI_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "pyjwt": ("jwt",),
    "gitpython": ("git",),
    "python-jose": ("jose",),
    "python-multipart": ("multipart", "python_multipart"),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "pycryptodome": ("Crypto", "Cryptodome"),
    "pycryptodomex": ("Cryptodome", "Crypto"),
    "pyopenssl": ("OpenSSL",),
    "python-dateutil": ("dateutil",),
    "python-dotenv": ("dotenv",),
    "attrs": ("attr", "attrs"),
    "mysqlclient": ("MySQLdb",),
    "psycopg2-binary": ("psycopg2",),
    "pypdf2": ("PyPDF2", "pypdf"),
    "pypdf": ("pypdf", "PyPDF2"),
    "python-docx": ("docx",),
    "python-magic": ("magic",),
    "ruamel-yaml": ("ruamel.yaml", "ruamel"),
    "djangorestframework": ("rest_framework",),
    "django-rest-framework": ("rest_framework",),
    "google-protobuf": ("google.protobuf",),
    "protobuf": ("google.protobuf",),
}

_MAVEN_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "com.alibaba:fastjson": ("com.alibaba.fastjson",),
    "com.fasterxml.jackson.core:jackson-databind": (
        "com.fasterxml.jackson.databind",
        "com.fasterxml.jackson",
    ),
    "com.google.code.gson:gson": ("com.google.gson",),
    "com.h2database:h2": ("org.h2",),
    "com.nimbusds:nimbus-jose-jwt": ("com.nimbusds",),
    "com.thoughtworks.xstream:xstream": ("com.thoughtworks.xstream",),
    "commons-collections:commons-collections": ("org.apache.commons.collections",),
    "commons-fileupload:commons-fileupload": ("org.apache.commons.fileupload",),
    "commons-io:commons-io": ("org.apache.commons.io",),
    "io.netty:netty-codec-http": ("io.netty.handler.codec.http", "io.netty"),
    "io.netty:netty-handler": ("io.netty.handler", "io.netty"),
    "mysql:mysql-connector-java": ("com.mysql",),
    "org.apache.commons:commons-compress": ("org.apache.commons.compress",),
    "org.apache.commons:commons-text": ("org.apache.commons.text",),
    "org.apache.logging.log4j:log4j-core": ("org.apache.logging.log4j",),
    "org.apache.poi:poi": ("org.apache.poi",),
    "org.apache.shiro:shiro-core": ("org.apache.shiro",),
    "org.apache.tomcat.embed:tomcat-embed-core": ("org.apache.catalina", "org.apache.tomcat"),
    "org.apache.xmlgraphics:batik-bridge": ("org.apache.batik",),
    "org.bitbucket.b_c:jose4j": ("org.jose4j",),
    "org.bouncycastle:bcprov-jdk15on": ("org.bouncycastle",),
    "org.eclipse.jetty:jetty-http": ("org.eclipse.jetty",),
    "org.freemarker:freemarker": ("freemarker",),
    "org.postgresql:postgresql": ("org.postgresql",),
    "org.springframework.security:spring-security-config": ("org.springframework.security",),
    "org.springframework.security:spring-security-webflux": ("org.springframework.security",),
    "org.springframework:spring-beans": ("org.springframework.beans",),
    "org.springframework:spring-core": ("org.springframework.core",),
    "org.springframework:spring-expression": ("org.springframework.expression",),
    "org.springframework:spring-web": ("org.springframework.web",),
    "org.springframework:spring-webmvc": (
        "org.springframework.web.servlet",
        "org.springframework.web",
    ),
    "org.yaml:snakeyaml": ("org.yaml.snakeyaml",),
}

_PACKAGIST_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "cakephp/cakephp": ("Cake",),
    "composer/composer": ("Composer",),
    "dompdf/dompdf": ("Dompdf",),
    "facade/ignition": ("Facade\\Ignition",),
    "firebase/php-jwt": ("Firebase\\JWT",),
    "guzzlehttp/guzzle": ("GuzzleHttp",),
    "guzzlehttp/psr7": ("GuzzleHttp\\Psr7",),
    "league/flysystem": ("League\\Flysystem",),
    "phpmailer/phpmailer": ("PHPMailer",),
    "phpoffice/phpspreadsheet": ("PhpOffice\\PhpSpreadsheet",),
    "symfony/http-client": ("Symfony\\Component\\HttpClient",),
    "symfony/http-foundation": ("Symfony\\Component\\HttpFoundation",),
    "symfony/http-kernel": ("Symfony\\Component\\HttpKernel",),
    "symfony/security-http": ("Symfony\\Component\\Security\\Http",),
    "symfony/twig-bridge": ("Symfony\\Bridge\\Twig",),
    "symfony/yaml": ("Symfony\\Component\\Yaml",),
    "twig/twig": ("Twig",),
}

# Well-known symbols used when a file imports a library via wildcard (e.g. `import pkg.*`).
_WILDCARD_SYMBOL_HINTS: dict[str, tuple[str, ...]] = {
    "pyyaml": ("load", "unsafe_load", "full_load", "safe_load", "load_all", "dump"),
    "com.alibaba:fastjson": ("JSON", "JSONObject", "JSONArray", "ParserConfig"),
    "org.yaml:snakeyaml": ("Yaml", "Constructor", "SafeConstructor"),
    "com.fasterxml.jackson.core:jackson-databind": ("ObjectMapper", "JsonMapper"),
    "com.thoughtworks.xstream:xstream": ("XStream",),
    "org.apache.logging.log4j:log4j-core": ("LogManager", "Logger"),
    "org.apache.shiro:shiro-core": ("SecurityUtils", "Subject"),
    "lodash": ("template", "merge", "set", "defaultsDeep", "zipObjectDeep"),
}

# Regex fallbacks for import extraction when CodeIndex is unavailable.
_PY_IMPORT_RE = re.compile(r"^\s*import\s+(.+)$")
_PY_FROM_RE = re.compile(r"^\s*from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\s+(.+)$")
_JS_IMPORT_FROM_RE = re.compile(
    r"""^\s*(?:import|export)\s+(?:type\s+)?(.+?)\s+from\s+["']([^"']+)["']"""
)
_JS_BARE_IMPORT_RE = re.compile(r"""^\s*import\s+["']([^"']+)["']""")
_JS_REQUIRE_RE = re.compile(
    r"""(?:(?:const|let|var)\s+(\{[^}]+\}|[A-Za-z_$][\w$]*)\s*=\s*)?require\s*\(\s*["']([^"']+)["']\s*\)"""
)
_JS_DYN_IMPORT_RE = re.compile(r"""\bimport\s*\(\s*["']([^"']+)["']\s*\)""")
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.*]*)\s*;?")
_GO_SINGLE_IMPORT_RE = re.compile(r"""^\s*import\s+(?:([A-Za-z_]\w*|\.|_)\s+)?["']([^"']+)["']""")
_GO_BLOCK_START_RE = re.compile(r"^\s*import\s*\(")
_GO_BLOCK_ENTRY_RE = re.compile(r"""^\s*(?:([A-Za-z_]\w*|\.|_)\s+)?["']([^"']+)["']""")
_PHP_USE_RE = re.compile(
    r"^\s*use\s+(?:function\s+|const\s+)?\\?([A-Za-z_][A-Za-z0-9_\\]*)(?:\s+as\s+([A-Za-z_]\w*))?\s*;"
)
_RUST_USE_RE = re.compile(r"^\s*(?:pub\s+)?use\s+(?:::)?([A-Za-z_][A-Za-z0-9_:*{},\s]+?)\s*;")
_RUST_EXTERN_RE = re.compile(r"^\s*extern\s+crate\s+([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*;")


@dataclass(frozen=True)
class _ImportHit:
    file_path: str
    language: str
    imported_module: str
    imported_name: str | None
    alias: str | None
    line: int


@dataclass(frozen=True)
class _CallSite:
    callee_name: str
    callee_qualifier: str | None
    line: int
    caller_symbol_id: str | None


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


def _is_test_path(rel_posix: str) -> bool:
    if _base_is_test_path(rel_posix):
        return True
    parts = PurePosixPath(rel_posix).parts
    if any(part.lower() in _EXTRA_TEST_DIR_PARTS for part in parts[:-1]):
        return True
    return bool(parts and _EXTRA_TEST_FILE_RE.search(parts[-1]))


def _is_comment_line(language: str, line: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return True
    if language == "python":
        return stripped.startswith("#")
    if language == "php":
        return stripped.startswith(("//", "#", "/*", "*/", "*"))
    return stripped.startswith(("//", "/*", "*/", "*"))


def _is_import_line(language: str, line: str) -> bool:
    stripped = line.lstrip()
    if language == "python":
        return stripped.startswith(("import ", "from "))
    if language in {"javascript", "typescript"}:
        return (
            stripped.startswith(("import ", "export "))
            and "from " in stripped
            or bool(_JS_BARE_IMPORT_RE.match(line) or _JS_REQUIRE_RE.match(stripped))
        )
    if language in {"java", "kotlin"}:
        return stripped.startswith("import ")
    if language == "go":
        return stripped.startswith("import ") or bool(_GO_BLOCK_ENTRY_RE.match(line))
    if language == "php":
        return stripped.startswith("use ")
    if language == "rust":
        return stripped.startswith(("use ", "pub use ", "extern crate "))
    return False


def _read_lines_safe(
    root: Path,
    root_resolved: Path,
    rel_path: str,
    cache: dict[str, list[str] | None],
) -> list[str] | None:
    if rel_path in cache:
        return cache[rel_path]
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


def _read_text_safe(
    root: Path,
    root_resolved: Path,
    rel_path: str,
    max_bytes: int,
) -> str | None:
    target = root / rel_path
    try:
        resolved = target.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved):
            return None
        st = resolved.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        return resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
