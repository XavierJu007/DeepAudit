"""Deterministic Reachable SCA classifier for dependency CVEs.

Maps dependency CVE package coordinates across PyPI, npm, Maven, Go, Packagist,
and crates.io to source import prefixes, scans CodeIndex imports/call-edges (with
fast non-test regex fallback under ``root``), and leverages CallSupergraph
entrypoint connectivity to classify each CVE as:
- ``"reachable"``: imported AND referenced/called in non-test source code.
- ``"imported_only"``: imported in non-test source code, no direct symbol/call usage matched.
- ``"unreachable"``: declared in manifest/lockfile only, zero non-test source imports found.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from xml.parsers import expat

_MAX_SOURCE_FILES = 1500
_MAX_SOURCE_BYTES = 512 * 1024
_MAX_MANIFEST_FILES = 200
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_EVIDENCE_REFS = 8

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".venv",
        "venv",
        ".next",
        ".nuxt",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "testdata",
        "fixtures",
        "mocks",
        "e2e",
    }
)
_TEST_DIR_PARTS = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "testdata", "fixtures", "mocks", "e2e"}
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.(?:py|go)$|\.(?:test|spec)\.[cm]?[jt]sx?$|"
    r"Tests?\.(?:java|kt)$|^conftest\.py$)",
    re.I,
)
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
    parts = PurePosixPath(rel_posix).parts
    if any(part.lower() in _TEST_DIR_PARTS for part in parts[:-1]):
        return True
    return bool(parts and _TEST_FILE_RE.search(parts[-1]))


def _infer_ecosystem(cve: dict[str, Any]) -> str:
    raw = str(cve.get("ecosystem") or "").strip().lower()
    if raw in {"pypi", "python"}:
        return "pypi"
    if raw in {"npm", "node", "javascript", "typescript"}:
        return "npm"
    if raw in {"maven", "java", "gradle"}:
        return "maven"
    if raw in {"go", "golang"}:
        return "go"
    if raw in {"packagist", "composer", "php"}:
        return "packagist"
    if raw in {"crates.io", "cargo", "rust"}:
        return "crates.io"

    manifest = PurePosixPath(str(cve.get("manifest_path") or "")).name.lower()
    if manifest in {"requirements.txt", "pyproject.toml", "pipfile", "poetry.lock"}:
        return "pypi"
    if manifest in {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
        return "npm"
    if manifest in {"pom.xml", "build.gradle", "build.gradle.kts"}:
        return "maven"
    if manifest in {"go.mod", "go.sum"}:
        return "go"
    if manifest in {"composer.json", "composer.lock"}:
        return "packagist"
    if manifest in {"cargo.toml", "cargo.lock"}:
        return "crates.io"

    pkg = str(cve.get("package") or "").strip()
    if ":" in pkg:
        return "maven"
    if pkg.startswith(("github.com/", "golang.org/", "gopkg.in/", "google.golang.org/", "go.")):
        return "go"
    if pkg.startswith("@"):
        return "npm"
    return "pypi"


def _package_import_prefixes(ecosystem: str, package: str) -> tuple[str, ...]:
    """Map ecosystem + package coordinate to candidate source import prefixes."""
    pkg = package.strip()
    if not pkg:
        return ()

    if ecosystem == "pypi":
        norm = re.sub(r"[-_.]+", "-", pkg).lower()
        if norm in _PYPI_IMPORT_ALIASES:
            return _PYPI_IMPORT_ALIASES[norm]
        underscored = re.sub(r"[-.]+", "_", pkg.lower())
        candidates = [underscored]
        if "." in pkg:
            candidates.append(pkg.lower())
        return tuple(dict.fromkeys(candidates))

    if ecosystem == "maven":
        key = pkg.lower()
        if key in _MAVEN_IMPORT_ALIASES:
            return _MAVEN_IMPORT_ALIASES[key]
        if ":" in pkg:
            group_id, artifact_id = (p.strip() for p in pkg.split(":", 1))
        else:
            group_id, artifact_id = pkg, ""
        prefixes: list[str] = []
        art_clean = re.sub(r"[-_]+", ".", artifact_id.lower()).strip(".")
        if group_id and artifact_id:
            if group_id.lower() == "org.springframework" and artifact_id.lower().startswith(
                "spring-"
            ):
                sub = artifact_id.lower()[len("spring-") :].replace("-", ".")
                prefixes.append(f"org.springframework.{sub}")
            group_parts = [p for p in group_id.split(".") if p]
            art_tokens = [t for t in re.split(r"[-_.]+", artifact_id.lower()) if t]
            if art_tokens and art_tokens[0] == group_parts[-1].lower():
                prefixes.append(group_id)
                if len(art_tokens) > 1:
                    prefixes.append(f"{group_id}.{'.'.join(art_tokens[1:])}")
            else:
                if art_clean:
                    prefixes.append(f"{group_id}.{art_clean}")
                if len(group_parts) >= 3:
                    prefixes.append(group_id)
        elif group_id:
            prefixes.append(group_id)
        return tuple(dict.fromkeys(prefixes))

    if ecosystem == "npm":
        return (pkg,)

    if ecosystem == "go":
        return (pkg,)

    if ecosystem == "packagist":
        key = pkg.lower()
        if key in _PACKAGIST_IMPORT_ALIASES:
            return _PACKAGIST_IMPORT_ALIASES[key]
        if "/" in pkg:
            vendor, name = pkg.split("/", 1)
            v_clean = "".join(part.capitalize() for part in re.split(r"[-_]+", vendor) if part)
            n_clean = "".join(part.capitalize() for part in re.split(r"[-_]+", name) if part)
            out = [f"{v_clean}\\{n_clean}"]
            if vendor.lower() == name.lower():
                out.append(v_clean)
            return tuple(dict.fromkeys(out))
        return (pkg,)

    if ecosystem == "crates.io":
        return (pkg.replace("-", "_"),)

    return (pkg,)


def _import_matches_prefix(ecosystem: str, imported_module: str, prefixes: tuple[str, ...]) -> bool:
    mod = imported_module.strip()
    if not mod or not prefixes:
        return False

    if ecosystem == "pypi":
        mod_l = mod.lower()
        for pref in prefixes:
            p = pref.lower()
            if mod_l == p or mod_l.startswith(p + "."):
                return True
        return False

    if ecosystem == "maven":
        mod_clean = mod.removesuffix(".*")
        for pref in prefixes:
            if mod_clean == pref or mod_clean.startswith(pref + "."):
                return True
        return False

    if ecosystem == "npm":
        for pref in prefixes:
            if mod == pref or mod.startswith(pref + "/"):
                return True
        return False

    if ecosystem == "go":
        for pref in prefixes:
            if mod == pref or mod.startswith(pref + "/"):
                return True
        return False

    if ecosystem == "packagist":
        mod_norm = mod.lstrip("\\").replace("/", "\\").lower()
        for pref in prefixes:
            p = pref.lstrip("\\").replace("/", "\\").lower()
            if mod_norm == p or mod_norm.startswith(p + "\\"):
                return True
        return False

    if ecosystem == "crates.io":
        mod_norm = mod.lstrip(":")
        for pref in prefixes:
            if mod_norm == pref or mod_norm.startswith(pref + "::"):
                return True
        return False

    return False


def _go_default_ident(import_path: str) -> list[str]:
    clean = re.sub(r"/v\d+$", "", import_path.strip().rstrip("/"))
    tail = clean.rsplit("/", 1)[-1]
    tail = re.sub(r"\.v\d+$", "", tail)
    if not tail:
        return []
    candidates = [tail]
    if "-" in tail:
        parts = [p for p in tail.split("-") if p and p.lower() != "go"]
        if parts:
            candidates.append(parts[-1])
            candidates.append(parts[0])
    return [c for c in dict.fromkeys(candidates) if re.match(r"^[A-Za-z_]\w*$", c)]


def _local_identifiers_for_import(hit: _ImportHit, ecosystem: str) -> tuple[list[str], bool]:
    """Return ``(local_identifiers, is_wildcard)`` bound by an import record."""
    if ecosystem == "go":
        if hit.alias == "_":
            return [], False
        if hit.alias == ".":
            return [], True
        if hit.alias and re.match(r"^[A-Za-z_]\w*$", hit.alias):
            return [hit.alias], False
        return _go_default_ident(hit.imported_module), False

    if hit.imported_name == "*" and not hit.alias:
        return [], True

    if hit.alias and re.match(r"^[A-Za-z_$][\w$]*$", hit.alias):
        return [hit.alias], False

    if hit.imported_name and hit.imported_name not in {"*", "default"}:
        tail = hit.imported_name.rsplit(".", 1)[-1].rsplit("\\", 1)[-1].rsplit("::", 1)[-1]
        if re.match(r"^[A-Za-z_$][\w$]*$", tail):
            return [tail], False

    if ecosystem == "pypi" and hit.imported_module:
        # `import foo.bar` binds `foo` in Python; also allow `foo.bar`.
        root_ident = hit.imported_module.split(".", 1)[0]
        if re.match(r"^[A-Za-z_]\w*$", root_ident):
            return [root_ident], False

    if ecosystem == "crates.io" and hit.imported_module:
        tail = hit.imported_module.rsplit("::", 1)[-1]
        if tail == "*":
            return [], True
        if re.match(r"^[A-Za-z_]\w*$", tail):
            return [tail], False

    return [], False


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


def _extract_imports_regex(rel_path: str, language: str, lines: list[str]) -> list[_ImportHit]:
    hits: list[_ImportHit] = []
    in_go_import_block = False

    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or _is_comment_line(language, line):
            continue

        if language == "python":
            if m := _PY_FROM_RE.match(line):
                mod = m.group(1)
                raw_names = m.group(2).split("#", 1)[0].strip().strip("()")
                if raw_names == "*":
                    hits.append(_ImportHit(rel_path, language, mod, "*", None, idx))
                else:
                    for part in raw_names.split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if " as " in item:
                            name, alias = (p.strip() for p in item.split(" as ", 1))
                        else:
                            name, alias = item, None
                        hits.append(_ImportHit(rel_path, language, mod, name, alias, idx))
            elif m := _PY_IMPORT_RE.match(line):
                raw_mods = m.group(1).split("#", 1)[0].strip()
                for part in raw_mods.split(","):
                    item = part.strip()
                    if not item:
                        continue
                    if " as " in item:
                        mod, alias = (p.strip() for p in item.split(" as ", 1))
                    else:
                        mod, alias = item, None
                    hits.append(_ImportHit(rel_path, language, mod, None, alias, idx))

        elif language in {"javascript", "typescript"}:
            if m := _JS_IMPORT_FROM_RE.match(line):
                clause, mod = m.group(1).strip(), m.group(2).strip()
                if clause.startswith("* as "):
                    hits.append(_ImportHit(rel_path, language, mod, "*", clause[5:].strip(), idx))
                elif "{" in clause and "}" in clause:
                    before = clause.split("{", 1)[0].strip().rstrip(",").strip()
                    if before and re.match(r"^[A-Za-z_$][\w$]*$", before):
                        hits.append(_ImportHit(rel_path, language, mod, "default", before, idx))
                    inside = clause.split("{", 1)[1].split("}", 1)[0]
                    for part in inside.split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if " as " in item:
                            name, alias = (p.strip() for p in item.split(" as ", 1))
                        else:
                            name, alias = item, None
                        hits.append(_ImportHit(rel_path, language, mod, name, alias, idx))
                elif re.match(r"^[A-Za-z_$][\w$]*$", clause):
                    hits.append(_ImportHit(rel_path, language, mod, "default", clause, idx))
                else:
                    hits.append(_ImportHit(rel_path, language, mod, None, None, idx))
            elif m := _JS_BARE_IMPORT_RE.match(line):
                hits.append(_ImportHit(rel_path, language, m.group(1).strip(), None, None, idx))
            for m in _JS_REQUIRE_RE.finditer(line):
                binding, mod = (m.group(1) or "").strip(), m.group(2).strip()
                if binding.startswith("{") and binding.endswith("}"):
                    for part in binding[1:-1].split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if ":" in item:
                            name, alias = (p.strip() for p in item.split(":", 1))
                        else:
                            name, alias = item, None
                        hits.append(_ImportHit(rel_path, language, mod, name, alias, idx))
                elif binding:
                    hits.append(_ImportHit(rel_path, language, mod, None, binding, idx))
                else:
                    hits.append(_ImportHit(rel_path, language, mod, None, None, idx))
            for m in _JS_DYN_IMPORT_RE.finditer(line):
                hits.append(_ImportHit(rel_path, language, m.group(1).strip(), None, None, idx))

        elif language in {"java", "kotlin"}:
            if m := _JAVA_IMPORT_RE.match(line):
                path = m.group(1)
                if path.endswith(".*"):
                    hits.append(_ImportHit(rel_path, language, path, "*", None, idx))
                else:
                    tail = path.rsplit(".", 1)[-1]
                    hits.append(_ImportHit(rel_path, language, path, tail, None, idx))

        elif language == "go":
            if in_go_import_block:
                if stripped.startswith(")"):
                    in_go_import_block = False
                    continue
                if m := _GO_BLOCK_ENTRY_RE.match(line):
                    hits.append(_ImportHit(rel_path, language, m.group(2), None, m.group(1), idx))
            elif _GO_BLOCK_START_RE.match(line):
                in_go_import_block = True
            elif m := _GO_SINGLE_IMPORT_RE.match(line):
                hits.append(_ImportHit(rel_path, language, m.group(2), None, m.group(1), idx))

        elif language == "php":
            if m := _PHP_USE_RE.match(line):
                path = m.group(1)
                alias = m.group(2)
                tail = path.rsplit("\\", 1)[-1]
                hits.append(_ImportHit(rel_path, language, path, tail, alias, idx))

        elif language == "rust":
            if m := _RUST_EXTERN_RE.match(line):
                crate = m.group(1)
                alias = m.group(2)
                hits.append(_ImportHit(rel_path, language, crate, crate, alias, idx))
            elif m := _RUST_USE_RE.match(line):
                expr = m.group(1).strip()
                if "{" in expr and "}" in expr:
                    prefix = expr.split("{", 1)[0].rstrip(":")
                    inside = expr.split("{", 1)[1].split("}", 1)[0]
                    for part in inside.split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if " as " in item:
                            name, alias = (p.strip() for p in item.split(" as ", 1))
                        else:
                            name, alias = item, None
                        full = f"{prefix}::{name}" if prefix else name
                        hits.append(_ImportHit(rel_path, language, full, name, alias, idx))
                else:
                    if " as " in expr:
                        path, alias = (p.strip() for p in expr.split(" as ", 1))
                    else:
                        path, alias = expr, None
                    tail = path.rsplit("::", 1)[-1]
                    hits.append(_ImportHit(rel_path, language, path, tail, alias, idx))

    return hits


def _load_imports_and_calls_from_code_index(
    code_index: Any,
    root: Path,
) -> tuple[list[_ImportHit], dict[str, list[_CallSite]]] | None:
    db = getattr(code_index, "_db", None)
    if db is None:
        return None
    try:
        import_rows = db.execute(
            """
            SELECT i.file_path, f.language, i.imported_module, i.imported_name, i.alias, i.line
            FROM imports i
            JOIN files f ON f.file_path = i.file_path
            WHERE f.is_test = 0 AND f.language IS NOT NULL
            """
        ).fetchall()
        call_rows = db.execute(
            """
            SELECT e.caller_file, e.callee_name, e.callee_qualifier, e.line, e.caller_symbol_id
            FROM call_edges e
            JOIN files f ON f.file_path = e.caller_file
            WHERE f.is_test = 0 AND f.language IS NOT NULL
            """
        ).fetchall()
    except Exception:
        return None

    imports: list[_ImportHit] = []
    for row in import_rows:
        rel = _safe_rel(row["file_path"], root)
        if not rel or _is_test_path(rel):
            continue
        mod = str(row["imported_module"] or "").strip()
        if not mod:
            continue
        imports.append(
            _ImportHit(
                file_path=rel,
                language=str(row["language"] or "").lower(),
                imported_module=mod,
                imported_name=str(row["imported_name"]) if row["imported_name"] else None,
                alias=str(row["alias"]) if row["alias"] else None,
                line=max(1, int(row["line"] or 1)),
            )
        )

    calls_by_file: dict[str, list[_CallSite]] = defaultdict(list)
    for row in call_rows:
        rel = _safe_rel(row["caller_file"], root)
        if not rel or _is_test_path(rel):
            continue
        cname = str(row["callee_name"] or "").strip()
        if not cname:
            continue
        calls_by_file[rel].append(
            _CallSite(
                callee_name=cname,
                callee_qualifier=str(row["callee_qualifier"]) if row["callee_qualifier"] else None,
                line=max(1, int(row["line"] or 1)),
                caller_symbol_id=str(row["caller_symbol_id"]) if row["caller_symbol_id"] else None,
            )
        )
    return imports, calls_by_file


def _scan_imports_from_disk(
    root: Path,
    root_resolved: Path,
    needed_langs: set[str],
    file_cache: dict[str, list[str] | None],
) -> list[_ImportHit]:
    if not root_resolved.is_dir():
        return []
    imports: list[_ImportHit] = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for fname in sorted(filenames):
            if scanned >= _MAX_SOURCE_FILES:
                return imports
            lang = _EXT_TO_LANG.get(PurePosixPath(fname).suffix.lower())
            if not lang or (needed_langs and lang not in needed_langs):
                continue
            fpath = current / fname
            try:
                rel = fpath.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if _is_test_path(rel):
                continue
            lines = _read_lines_safe(root, root_resolved, rel, file_cache)
            if lines is None:
                continue
            scanned += 1
            imports.extend(_extract_imports_regex(rel, lang, lines))
    return imports


def _compute_entrypoint_reachable(
    call_supergraph: Any,
    root: Path,
) -> tuple[set[str], set[str]]:
    """Compute (entrypoint_reachable_symbol_ids, entrypoint_reachable_files) via BFS."""
    if call_supergraph is None:
        return set(), set()
    symbols = getattr(call_supergraph, "symbols", None)
    out_edges = getattr(call_supergraph, "out_edges", None)
    entrypoints = getattr(call_supergraph, "entrypoints", None)
    if not isinstance(symbols, dict) or not isinstance(out_edges, dict) or not entrypoints:
        return set(), set()

    visited: set[str] = set()
    queue: deque[str] = deque()
    for ep_id in entrypoints:
        if ep_id in symbols and ep_id not in visited:
            visited.add(ep_id)
            queue.append(ep_id)

    while queue:
        sid = queue.popleft()
        for edge in out_edges.get(sid, ()):
            dst = getattr(edge, "dst_id", None)
            if dst and dst in symbols and dst not in visited:
                visited.add(dst)
                queue.append(dst)

    files: set[str] = set()
    for sid in visited:
        fp = _safe_rel(getattr(symbols[sid], "file_path", None), root)
        if fp:
            files.add(fp)
    return visited, files


def _find_usage_lines_in_file(
    lines: list[str] | None,
    language: str,
    identifiers: list[str],
    import_lines: set[int],
) -> list[int]:
    if not lines or not identifiers:
        return []
    escaped = "|".join(
        re.escape(ident) for ident in sorted(set(identifiers), key=len, reverse=True)
    )
    usage_re = re.compile(
        rf"(?<![A-Za-z0-9_$.])(?:{escaped})(?![A-Za-z0-9_$])\s*(?:\(|\.|::|->|\[)"
        rf"|\bnew\s+(?:{escaped})(?![A-Za-z0-9_$])"
    )
    matched: list[int] = []
    for idx, line in enumerate(lines, 1):
        if idx in import_lines:
            continue
        if _is_comment_line(language, line) or _is_import_line(language, line):
            continue
        if usage_re.search(line):
            matched.append(idx)
            if len(matched) >= 4:
                break
    return matched


def _find_call_edge_usages(
    calls: list[_CallSite],
    identifiers: list[str],
    reachable_sids: set[str],
) -> list[tuple[int, bool]]:
    if not calls or not identifiers:
        return []
    ident_set = set(identifiers)
    matched: list[tuple[int, bool]] = []
    seen_lines: set[int] = set()
    for call in calls:
        qual_head = (
            re.split(r"[.:\->\\]+", call.callee_qualifier)[0] if call.callee_qualifier else ""
        )
        if (
            (not call.callee_qualifier and call.callee_name in ident_set)
            or qual_head in ident_set
            or call.callee_qualifier in ident_set
        ):
            if call.line not in seen_lines:
                seen_lines.add(call.line)
                is_ep = bool(call.caller_symbol_id and call.caller_symbol_id in reachable_sids)
                matched.append((call.line, is_ep))
    return matched


def classify_cve_reachability(
    root: Path,
    dependency_cves: list[dict[str, Any]],
    code_index: Any = None,
    call_supergraph: Any = None,
) -> list[dict[str, Any]]:
    """Classify dependency CVEs as ``reachable``, ``imported_only``, or ``unreachable``."""
    if not dependency_cves:
        return []

    root_path = Path(root)
    root_resolved = root_path.resolve(strict=False)
    file_cache: dict[str, list[str] | None] = {}

    needed_langs: set[str] = set()
    cve_ecos: list[str] = []
    for cve in dependency_cves:
        eco = _infer_ecosystem(cve)
        cve_ecos.append(eco)
        needed_langs.update(_ECOSYSTEM_LANGS.get(eco, ()))

    indexed = (
        _load_imports_and_calls_from_code_index(code_index, root_path)
        if code_index is not None
        else None
    )
    if indexed is not None:
        all_imports, calls_by_file = indexed
    else:
        all_imports = _scan_imports_from_disk(root_path, root_resolved, needed_langs, file_cache)
        calls_by_file = {}

    reachable_sids, reachable_files = _compute_entrypoint_reachable(call_supergraph, root_path)

    classified: list[dict[str, Any]] = []
    for cve, eco in zip(dependency_cves, cve_ecos, strict=True):
        out = dict(cve)
        if isinstance(out.get("cwe_ids"), list):
            out["cwe_ids"] = list(out["cwe_ids"])

        package = str(cve.get("package") or "").strip()
        manifest = _safe_rel(cve.get("manifest_path"), root_path) or str(
            cve.get("manifest_path") or "dependency manifest"
        )
        prefixes = _package_import_prefixes(eco, package)
        allowed_langs = _ECOSYSTEM_LANGS.get(eco, frozenset())

        matching_imports = [
            hit
            for hit in all_imports
            if (not allowed_langs or hit.language in allowed_langs)
            and _import_matches_prefix(eco, hit.imported_module, prefixes)
        ]

        if not matching_imports:
            out["reachability"] = "unreachable"
            out["reachability_evidence"] = []
            out["reachability_reason"] = _sanitize_text(
                f"Package '{package}' is declared in {manifest}, with zero imports found in non-test source files.",
                root_path,
            )
            classified.append(out)
            continue

        # Group matched imports by file to locate direct symbol/call usages.
        by_file: dict[str, list[_ImportHit]] = defaultdict(list)
        for hit in matching_imports:
            by_file[hit.file_path].append(hit)

        ep_usage_refs: list[str] = []
        non_ep_usage_refs: list[str] = []
        import_refs: list[str] = []

        wildcard_hints = list(_WILDCARD_SYMBOL_HINTS.get(package.lower(), ()))

        for rel_path in sorted(by_file):
            file_hits = by_file[rel_path]
            file_lang = file_hits[0].language
            import_lines = {h.line for h in file_hits}
            for h in file_hits:
                ref = f"{rel_path}:{h.line}"
                if ref not in import_refs:
                    import_refs.append(ref)

            idents: list[str] = []
            has_wildcard = False
            for h in file_hits:
                bound, is_wild = _local_identifiers_for_import(h, eco)
                idents.extend(bound)
                if is_wild:
                    has_wildcard = True
            if has_wildcard:
                idents.extend(wildcard_hints)
            idents = list(dict.fromkeys(idents))

            file_ep_connected = rel_path in reachable_files
            found_usages: list[tuple[int, bool]] = []

            # 1. Check indexed call edges first.
            edge_hits = _find_call_edge_usages(
                calls_by_file.get(rel_path, ()), idents, reachable_sids
            )
            for ln, is_ep in edge_hits:
                found_usages.append((ln, is_ep or file_ep_connected))

            # 2. Check non-import source lines for direct symbol/call usage.
            lines = _read_lines_safe(root_path, root_resolved, rel_path, file_cache)
            src_lines = _find_usage_lines_in_file(lines, file_lang, idents, import_lines)
            existing_lines = {ln for ln, _ in found_usages}
            for ln in src_lines:
                if ln not in existing_lines:
                    found_usages.append((ln, file_ep_connected))

            for ln, is_ep in sorted(found_usages):
                ref = f"{rel_path}:{ln}"
                if is_ep:
                    if ref not in ep_usage_refs:
                        ep_usage_refs.append(ref)
                elif ref not in non_ep_usage_refs:
                    non_ep_usage_refs.append(ref)

        all_usage_refs = [*ep_usage_refs, *non_ep_usage_refs]
        if all_usage_refs:
            out["reachability"] = "reachable"
            out["reachability_evidence"] = all_usage_refs[:_MAX_EVIDENCE_REFS]
            sample = ", ".join(all_usage_refs[:3])
            if ep_usage_refs:
                out["reachability_reason"] = _sanitize_text(
                    f"Package '{package}' is imported and called from entrypoint-reachable source code ({sample}).",
                    root_path,
                )
            else:
                out["reachability_reason"] = _sanitize_text(
                    f"Package '{package}' is imported and referenced/called in non-test source code ({sample}).",
                    root_path,
                )
        else:
            out["reachability"] = "imported_only"
            out["reachability_evidence"] = import_refs[:_MAX_EVIDENCE_REFS]
            sample = ", ".join(import_refs[:3])
            out["reachability_reason"] = _sanitize_text(
                f"Package '{package}' is imported in non-test source ({sample}), but no direct symbol/call usage was matched.",
                root_path,
            )

        classified.append(out)

    return classified


# ---------------------------------------------------------------------------
# Wave 14B: Deterministic Gadget-Chain Reachable SCA
# ---------------------------------------------------------------------------

_MAVEN_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_REQ_SPEC_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:\s*(?:===|==|>=|<=|~=|!=|>|<)\s*([A-Za-z0-9.*+!_-]+))?"
)
_GO_MOD_REQ_RE = re.compile(r"^([^\s/]+(?:/[^\s]+)*)\s+(v[^\s]+)")
_GO_SUM_LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+\S+$")
_GRADLE_LOCK_RE = re.compile(r"^([^#=\s:]+):([^#=\s:]+):([^#=\s=]+)=")
_YARN_VERSION_RE = re.compile(r"""^\s+version(?::\s*|\s+)(?:"([^"]+)"|'([^']+)'|(\S+))\s*$""")
_PY_SAFE_LOADER_RE = re.compile(r"\b(?:C?SafeLoader|safe_load(?:_all)?)\b")
_JAVA_SAFE_YAML_RE = re.compile(r"\bSafeConstructor\b")
_JAVA_UNSAFE_YAML_CTOR_RE = re.compile(r"\bnew\s+(?:Yaml\s*\(\s*\)|Constructor\s*\()")
_JAVA_SIMPLE_EVAL_CTX_RE = re.compile(r"\bSimpleEvaluationContext\b")
_JAVA_STD_EVAL_CTX_RE = re.compile(r"\bStandardEvaluationContext\b")

_CLASSIFICATION_ORDER: dict[str, int] = {
    "gadget_chain_reachable": 0,
    "sink_without_known_gadget": 1,
    "unused_transitive_dep": 2,
}


@dataclass(frozen=True)
class _DependencyRecord:
    ecosystem: str
    name: str
    version: str
    manifest_path: str
    is_transitive: bool


@dataclass(frozen=True)
class _GadgetRule:
    gadget_id: str
    ecosystem: str
    canonical_package: str
    sink_family: str
    cwe_id: str
    languages: frozenset[str]
    is_stdlib: bool
    dep_matches: tuple[str, ...]
    # Inherently dangerous sink patterns (can emit sink_without_known_gadget).
    sink_patterns: tuple[re.Pattern[str], ...]
    # Patterns that are only dangerous when this specific gadget dep is present.
    gadget_only_patterns: tuple[re.Pattern[str], ...] = ()
    # File import prefixes required for gadget_only_patterns (empty = no import gate).
    gadget_import_prefixes: tuple[str, ...] = ()
    # Explicit SAST rule/message keywords (all lowercase).
    signal_keywords: tuple[str, ...] = ()


@dataclass(frozen=True)
class _SinkHit:
    file_path: str
    line: int
    signal_id: str | None = None
    via_gadget_only: bool = False


_JAVA_DESER_SINKS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bObjectInputStream\s*\("),
    re.compile(r"\.readObject\s*\("),
    re.compile(r"\bXMLDecoder\s*\("),
    re.compile(r"\.fromXML\s*\("),
    re.compile(r"\bHessian(?:2)?Input\s*\("),
    re.compile(r"\bKryo\s*\("),
)

_GADGET_RULES: tuple[_GadgetRule, ...] = (
    # --- Java (Maven / Gradle) ---
    _GadgetRule(
        gadget_id="maven:commons-collections:commons-collections",
        ecosystem="maven",
        canonical_package="commons-collections:commons-collections",
        sink_family="java_deserialization",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("commons-collections:commons-collections", ":commons-collections"),
        sink_patterns=_JAVA_DESER_SINKS,
        signal_keywords=("commons-collections", "invokertransformer", "chainedtransformer"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.commons:commons-collections4",
        ecosystem="maven",
        canonical_package="org.apache.commons:commons-collections4",
        sink_family="java_deserialization",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.commons:commons-collections4", ":commons-collections4"),
        sink_patterns=_JAVA_DESER_SINKS,
        signal_keywords=("commons-collections4",),
    ),
    _GadgetRule(
        gadget_id="maven:commons-beanutils:commons-beanutils",
        ecosystem="maven",
        canonical_package="commons-beanutils:commons-beanutils",
        sink_family="java_deserialization",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("commons-beanutils:commons-beanutils", ":commons-beanutils"),
        sink_patterns=_JAVA_DESER_SINKS,
        gadget_only_patterns=(
            re.compile(r"\b(?:BeanUtils|PropertyUtils)\.(?:populate|setProperty)\s*\("),
        ),
        gadget_import_prefixes=("org.apache.commons.beanutils",),
        signal_keywords=("commons-beanutils", "beancomparator"),
    ),
    _GadgetRule(
        gadget_id="maven:com.alibaba:fastjson",
        ecosystem="maven",
        canonical_package="com.alibaba:fastjson",
        sink_family="fastjson_autotype",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("com.alibaba:fastjson", ":fastjson"),
        sink_patterns=(
            re.compile(r"\bJSON\.parse(?:Object|Array)?\s*\("),
            re.compile(r"\.setAutoTypeSupport\s*\(\s*true"),
            re.compile(r"\bFeature\.SupportAutoType\b"),
        ),
        signal_keywords=("fastjson", "autotype"),
    ),
    _GadgetRule(
        gadget_id="maven:com.fasterxml.jackson.core:jackson-databind",
        ecosystem="maven",
        canonical_package="com.fasterxml.jackson.core:jackson-databind",
        sink_family="jackson_polymorphic",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("com.fasterxml.jackson.core:jackson-databind", ":jackson-databind"),
        sink_patterns=(
            re.compile(r"\.(?:enable|activate)DefaultTyping(?:AsProperty)?\s*\("),
            re.compile(r"\bJsonTypeInfo\.Id\.(?:CLASS|MINIMAL_CLASS)\b"),
            re.compile(
                r"@JsonTypeInfo\s*\([^)]*\b(?:use\s*=\s*)?(?:JsonTypeInfo\.)?Id\.(?:CLASS|MINIMAL_CLASS)\b"
            ),
            re.compile(
                r"\bDefaultTyping\.(?:NON_FINAL|JAVA_LANG_OBJECT|OBJECT_AND_NON_CONCRETE)\b"
            ),
        ),
        signal_keywords=(
            "defaulttyping",
            "default-typing",
            "default_typing",
            "jackson-polymorphic",
        ),
    ),
    _GadgetRule(
        gadget_id="maven:org.yaml:snakeyaml",
        ecosystem="maven",
        canonical_package="org.yaml:snakeyaml",
        sink_family="snakeyaml",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.yaml:snakeyaml", ":snakeyaml"),
        sink_patterns=(
            re.compile(r"\bnew\s+Yaml\s*\("),
            re.compile(r"\byaml\.load(?:All|As)?\s*\("),
            re.compile(r"\bnew\s+Constructor\s*\("),
        ),
        signal_keywords=("snakeyaml",),
    ),
    _GadgetRule(
        gadget_id="maven:org.codehaus.groovy:groovy",
        ecosystem="maven",
        canonical_package="org.codehaus.groovy:groovy",
        sink_family="groovy_eval",
        cwe_id="CWE-94",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=(
            "org.codehaus.groovy:groovy",
            "org.apache.groovy:groovy",
            ":groovy",
            ":groovy-all",
        ),
        sink_patterns=(
            re.compile(r"\bnew\s+GroovyShell\s*\("),
            re.compile(r"\bGroovyShell\b.*\.(?:evaluate|parse)\s*\("),
            re.compile(r"\bnew\s+GroovyClassLoader\s*\("),
            re.compile(r"\bnew\s+GroovyScriptEngine\s*\("),
            re.compile(r"\bEval\.me\s*\("),
            re.compile(r"""\bgetEngineByName\s*\(\s*["']groovy["']\s*\)"""),
        ),
        signal_keywords=("groovyshell", "groovyclassloader", "groovyscriptengine"),
    ),
    _GadgetRule(
        gadget_id="maven:org.springframework:spring-expression",
        ecosystem="maven",
        canonical_package="org.springframework:spring-expression",
        sink_family="spel",
        cwe_id="CWE-917",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.springframework:spring-expression", ":spring-expression"),
        sink_patterns=(
            re.compile(r"\bnew\s+SpelExpressionParser\s*\("),
            re.compile(r"\.parseExpression\s*\("),
        ),
        signal_keywords=("spel", "spelexpressionparser", "spring-expression"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.logging.log4j:log4j-core",
        ecosystem="maven",
        canonical_package="org.apache.logging.log4j:log4j-core",
        sink_family="log4j_jndi",
        cwe_id="CWE-917",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.logging.log4j:log4j-core", ":log4j-core"),
        sink_patterns=(
            re.compile(r"\bInitialContext\s*\([^)]*\)\s*\.lookup\s*\("),
            re.compile(r"""\.lookup\s*\(\s*["'](?:ldaps?|rmi|dns|iiop)://"""),
            re.compile(r"\bJndiLookup\b"),
            re.compile(r"\bJndiManager\b"),
        ),
        gadget_only_patterns=(
            re.compile(r"\bLogManager\.getLogger\s*\("),
            re.compile(
                r"\b(?:logger|log|LOG|LOGGER)\.(?:trace|debug|info|warn|error|fatal|log)\s*\("
            ),
        ),
        gadget_import_prefixes=("org.apache.logging.log4j",),
        signal_keywords=("log4j", "log4shell", "jndilookup", "cve-2021-44228"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.shiro:shiro-core",
        ecosystem="maven",
        canonical_package="org.apache.shiro:shiro-core",
        sink_family="shiro_rememberme",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.shiro:shiro-core", ":shiro-core"),
        sink_patterns=(
            re.compile(r"\bCookieRememberMeManager\b"),
            re.compile(r"\bAbstractRememberMeManager\b"),
            re.compile(r"\.setCipherKey\s*\("),
        ),
        signal_keywords=("shiro", "rememberme", "cookieremembermemanager"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.shiro:shiro-web",
        ecosystem="maven",
        canonical_package="org.apache.shiro:shiro-web",
        sink_family="shiro_rememberme",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.shiro:shiro-web", ":shiro-web"),
        sink_patterns=(
            re.compile(r"\bCookieRememberMeManager\b"),
            re.compile(r"\bAbstractRememberMeManager\b"),
            re.compile(r"\.setCipherKey\s*\("),
        ),
        signal_keywords=("shiro", "rememberme", "cookieremembermemanager"),
    ),
    # --- Python (PyPI / stdlib) ---
    _GadgetRule(
        gadget_id="pypi:pickle",
        ecosystem="pypi",
        canonical_package="pickle",
        sink_family="python_pickle",
        cwe_id="CWE-502",
        languages=frozenset({"python"}),
        is_stdlib=True,
        dep_matches=(),
        sink_patterns=(re.compile(r"\b(?:c?[Pp]ickle|_pickle)\.(?:loads?|Unpickler)\s*\("),),
        signal_keywords=("pickle", "cpickle"),
    ),
    _GadgetRule(
        gadget_id="pypi:pyyaml",
        ecosystem="pypi",
        canonical_package="pyyaml",
        sink_family="pyyaml",
        cwe_id="CWE-502",
        languages=frozenset({"python"}),
        is_stdlib=False,
        dep_matches=("pyyaml",),
        sink_patterns=(re.compile(r"\byaml\.(?:load|load_all|unsafe_load|full_load)\s*\("),),
        signal_keywords=("pyyaml", "yaml.load", "unsafe_load"),
    ),
    _GadgetRule(
        gadget_id="pypi:jsonpickle",
        ecosystem="pypi",
        canonical_package="jsonpickle",
        sink_family="jsonpickle",
        cwe_id="CWE-502",
        languages=frozenset({"python"}),
        is_stdlib=False,
        dep_matches=("jsonpickle",),
        sink_patterns=(re.compile(r"\bjsonpickle\.(?:decode|loads)\s*\("),),
        signal_keywords=("jsonpickle",),
    ),
    _GadgetRule(
        gadget_id="pypi:jinja2",
        ecosystem="pypi",
        canonical_package="jinja2",
        sink_family="jinja2_ssti",
        cwe_id="CWE-1336",
        languages=frozenset({"python"}),
        is_stdlib=False,
        dep_matches=("jinja2",),
        sink_patterns=(
            re.compile(r"\brender_template_string\s*\("),
            re.compile(r"\bEnvironment\s*\([^)]*autoescape\s*=\s*False"),
        ),
        gadget_only_patterns=(re.compile(r"\b(?:Template|from_string)\s*\("),),
        gadget_import_prefixes=("jinja2", "flask"),
        signal_keywords=("jinja2", "render_template_string", "ssti"),
    ),
    # --- Node / TypeScript (npm) ---
    _GadgetRule(
        gadget_id="npm:vm2",
        ecosystem="npm",
        canonical_package="vm2",
        sink_family="node_vm2",
        cwe_id="CWE-94",
        languages=frozenset({"javascript", "typescript"}),
        is_stdlib=False,
        dep_matches=("vm2",),
        sink_patterns=(re.compile(r"\bnew\s+(?:Node)?VM\s*\("),),
        gadget_only_patterns=(re.compile(r"\.(?:run|runFile)\s*\("),),
        gadget_import_prefixes=("vm2",),
        signal_keywords=("vm2", "nodevm"),
    ),
    _GadgetRule(
        gadget_id="npm:node-serialize",
        ecosystem="npm",
        canonical_package="node-serialize",
        sink_family="node_serialize",
        cwe_id="CWE-502",
        languages=frozenset({"javascript", "typescript"}),
        is_stdlib=False,
        dep_matches=("node-serialize",),
        sink_patterns=(re.compile(r"\.unserialize\s*\("),),
        signal_keywords=("node-serialize", "unserialize"),
    ),
    _GadgetRule(
        gadget_id="npm:lodash",
        ecosystem="npm",
        canonical_package="lodash",
        sink_family="lodash_pollution",
        cwe_id="CWE-1321",
        languages=frozenset({"javascript", "typescript"}),
        is_stdlib=False,
        dep_matches=("lodash",),
        sink_patterns=(
            re.compile(
                r"\blodash\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep|template)\s*\("
            ),
            re.compile(r"\b_\.(?:defaultsDeep|zipObjectDeep)\s*\("),
        ),
        signal_keywords=("lodash", "prototype-pollution", "prototype pollution"),
    ),
    # --- Go (Go modules / stdlib) ---
    _GadgetRule(
        gadget_id="go:text/template",
        ecosystem="go",
        canonical_package="text/template",
        sink_family="go_text_template",
        cwe_id="CWE-1336",
        languages=frozenset({"go"}),
        is_stdlib=True,
        dep_matches=(),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:New|ParseFiles|ParseGlob|Must)\s*\("),),
        gadget_import_prefixes=("text/template",),
        signal_keywords=("text/template",),
    ),
    _GadgetRule(
        gadget_id="go:gopkg.in/yaml.v2",
        ecosystem="go",
        canonical_package="gopkg.in/yaml.v2",
        sink_family="go_yaml",
        cwe_id="CWE-502",
        languages=frozenset({"go"}),
        is_stdlib=False,
        dep_matches=("gopkg.in/yaml.v2",),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:Unmarshal|NewDecoder)\s*\("),),
        gadget_import_prefixes=("gopkg.in/yaml.v2",),
        signal_keywords=("gopkg.in/yaml.v2",),
    ),
    _GadgetRule(
        gadget_id="go:gopkg.in/yaml.v3",
        ecosystem="go",
        canonical_package="gopkg.in/yaml.v3",
        sink_family="go_yaml",
        cwe_id="CWE-502",
        languages=frozenset({"go"}),
        is_stdlib=False,
        dep_matches=("gopkg.in/yaml.v3",),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:Unmarshal|NewDecoder)\s*\("),),
        gadget_import_prefixes=("gopkg.in/yaml.v3",),
        signal_keywords=("gopkg.in/yaml.v3",),
    ),
    _GadgetRule(
        gadget_id="go:os/exec",
        ecosystem="go",
        canonical_package="os/exec",
        sink_family="go_exec",
        cwe_id="CWE-78",
        languages=frozenset({"go"}),
        is_stdlib=True,
        dep_matches=(),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:Command|CommandContext)\s*\("),),
        gadget_import_prefixes=("os/exec",),
        signal_keywords=("os/exec", "exec.command"),
    ),
)


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _strip_xml_tag(tag: str) -> str:
    if "}" in tag:
        tag = tag.split("}", 1)[1]
    if ":" in tag:
        tag = tag.rsplit(":", 1)[1]
    return tag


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


def _parse_pom_xml_raw(text: str) -> tuple[dict[str, str], list[tuple[str, str, str, bool]]]:
    """Parse Maven pom.xml via stdlib expat with DTD/entity declarations rejected."""
    props: dict[str, str] = {}
    raw_deps: list[tuple[str, str, str, bool]] = []
    stack: list[str] = []
    text_buf: list[str] = []
    dep_fields: dict[str, str] | None = None
    dep_is_managed = False

    def _reject_dtd(*_args: Any) -> None:
        raise ValueError("DTD/entity declarations are disallowed")

    def _start(tag: str, _attrs: dict[str, str]) -> None:
        nonlocal dep_fields, dep_is_managed
        if len(stack) >= 64:
            raise ValueError("XML nesting limit exceeded")
        clean = _strip_xml_tag(tag)
        stack.append(clean)
        text_buf.clear()
        if clean == "dependency":
            dep_fields = {}
            dep_is_managed = "dependencyManagement" in stack

    def _chars(data: str) -> None:
        text_buf.append(data)

    def _end(tag: str) -> None:
        nonlocal dep_fields, dep_is_managed
        clean = _strip_xml_tag(tag)
        value = "".join(text_buf).strip()
        text_buf.clear()
        parent = stack[-2] if len(stack) >= 2 else ""

        if value:
            if parent == "properties" and len(stack) == 3 and stack[0] == "project":
                props[clean] = value
            elif parent == "project" and len(stack) == 2 and clean in {"groupId", "version"}:
                props.setdefault(f"project.{clean}", value)
            elif (
                dep_fields is not None
                and parent == "dependency"
                and clean
                in {
                    "groupId",
                    "artifactId",
                    "version",
                    "scope",
                }
            ):
                dep_fields[clean] = value

        if clean == "dependency" and dep_fields is not None:
            scope = dep_fields.get("scope", "").lower()
            if scope != "test":
                gid = dep_fields.get("groupId", "")
                aid = dep_fields.get("artifactId", "")
                ver = dep_fields.get("version", "")
                if gid and aid:
                    raw_deps.append((gid, aid, ver, dep_is_managed))
            dep_fields = None
            dep_is_managed = False

        if stack:
            stack.pop()

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = lambda *_args: 0
    parser.StartElementHandler = _start
    parser.CharacterDataHandler = _chars
    parser.EndElementHandler = _end
    try:
        parser.Parse(text, True)
    except (expat.ExpatError, ValueError):
        return {}, []
    return props, raw_deps


def _resolve_maven_prop(value: str, props: dict[str, str]) -> str:
    resolved = value.strip()
    for _ in range(2):
        if "${" not in resolved:
            break
        nxt = _MAVEN_PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), resolved).strip()
        if nxt == resolved:
            break
        resolved = nxt
    return "" if "${" in resolved else resolved


def _parse_gradle_lockfile(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        match = _GRADLE_LOCK_RE.match(line)
        if match:
            coord = f"{match.group(1)}:{match.group(2)}"
            deps.append(_DependencyRecord("maven", coord, match.group(3), rel_path, True))
    return deps


def _parse_go_mod(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    in_require = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        is_indirect = "// indirect" in stripped
        code = stripped.split("//", 1)[0].strip()
        if not code:
            continue
        if code.startswith("require ("):
            in_require = True
            continue
        if in_require:
            if code == ")":
                in_require = False
                continue
            match = _GO_MOD_REQ_RE.match(code)
            if match:
                deps.append(
                    _DependencyRecord("go", match.group(1), match.group(2), rel_path, is_indirect)
                )
        elif code.startswith("require "):
            rest = code[len("require ") :].strip()
            match = _GO_MOD_REQ_RE.match(rest)
            if match:
                deps.append(
                    _DependencyRecord("go", match.group(1), match.group(2), rel_path, is_indirect)
                )
    return deps


def _parse_go_sum(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _GO_SUM_LINE_RE.match(line)
        if match:
            ver = match.group(2).removesuffix("/go.mod")
            deps.append(_DependencyRecord("go", match.group(1), ver, rel_path, True))
    return deps


def _parse_package_json(text: str, rel_path: str) -> list[_DependencyRecord]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []
    deps: list[_DependencyRecord] = []
    for section in ("dependencies", "optionalDependencies", "peerDependencies"):
        entries = doc.get(section)
        if not isinstance(entries, dict):
            continue
        for name, ver in entries.items():
            if isinstance(name, str) and name.strip():
                ver_s = ver.strip() if isinstance(ver, str) else ""
                deps.append(_DependencyRecord("npm", name.strip(), ver_s, rel_path, False))
    return deps


def _parse_package_lock_json(text: str, rel_path: str) -> list[_DependencyRecord]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []
    deps: list[_DependencyRecord] = []
    packages = doc.get("packages")
    if isinstance(packages, dict):
        root_meta = packages.get("") if isinstance(packages.get(""), dict) else {}
        direct_names: set[str] = set()
        for section in ("dependencies", "optionalDependencies", "peerDependencies"):
            entries = root_meta.get(section)
            if isinstance(entries, dict):
                direct_names.update(k for k in entries if isinstance(k, str))
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            idx = pkg_path.rfind("node_modules/")
            if idx == -1:
                continue
            pkg_name = pkg_path[idx + len("node_modules/") :].strip()
            ver = meta.get("version")
            ver_s = ver.strip() if isinstance(ver, str) else ""
            if pkg_name:
                is_direct = pkg_path == f"node_modules/{pkg_name}" and pkg_name in direct_names
                deps.append(_DependencyRecord("npm", pkg_name, ver_s, rel_path, not is_direct))
        return deps

    def _walk_v1(node: dict[str, Any]) -> None:
        raw_deps = node.get("dependencies")
        if not isinstance(raw_deps, dict):
            return
        for pkg_name, meta in raw_deps.items():
            if not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            ver_s = (
                ver.strip()
                if isinstance(ver, str) and not ver.startswith(("file:", "git+", "http"))
                else ""
            )
            deps.append(_DependencyRecord("npm", str(pkg_name).strip(), ver_s, rel_path, True))
            _walk_v1(meta)

    _walk_v1(doc)
    return deps


def _parse_pnpm_pkg_key(raw_key: str) -> tuple[str, str] | None:
    key = raw_key.strip().rstrip(":").strip().strip("'\"")
    if not key:
        return None
    key = key.lstrip("/")
    if not key:
        return None
    # Strip peer dependency suffixes such as '(react@18.2.0)' or '_peer@1.0'.
    key = key.split("(", 1)[0]
    # pnpm v6/v9 format: pkg@ver or @scope/pkg@ver (distinguish from v5 pkg/ver_peer@ver)
    at_idx = key.find("@", 1 if key.startswith("@") else 0)
    if at_idx > 0:
        name = key[:at_idx].strip()
        is_valid_v6_name = "/" not in name if not name.startswith("@") else name.count("/") == 1
        if is_valid_v6_name:
            ver = key[at_idx + 1 :].split("_", 1)[0].strip()
            if name and ver:
                return name, ver
            return None
    # pnpm v5 format: pkg/ver or @scope/pkg/ver
    parts = key.split("/")
    if key.startswith("@") and len(parts) >= 3:
        return f"{parts[0]}/{parts[1]}", parts[2].split("_", 1)[0].strip()
    if not key.startswith("@") and len(parts) >= 2:
        return parts[0], parts[1].split("_", 1)[0].strip()
    return None


def _parse_pnpm_lock_yaml(text: str, rel_path: str) -> list[_DependencyRecord]:
    """Parse pnpm-lock.yaml (v5/v6/v9) using stdlib regex scanning (no YAML loader)."""
    deps: list[_DependencyRecord] = []
    in_packages = False
    entry_indent: int | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_packages = stripped == "packages:"
            entry_indent = None
            continue
        if not in_packages:
            continue
        if entry_indent is None:
            entry_indent = indent
        if indent != entry_indent or not stripped.endswith(":"):
            continue
        parsed = _parse_pnpm_pkg_key(stripped)
        if parsed:
            deps.append(_DependencyRecord("npm", parsed[0], parsed[1], rel_path, True))
    return deps


def _parse_yarn_lock(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    current_pkg: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            header_first = raw_line.split(",", 1)[0].strip().rstrip(":").strip("'\"")
            if header_first == "__metadata":
                current_pkg = None
                continue
            if header_first.startswith("@"):
                at_idx = header_first.find("@", 1)
                current_pkg = header_first[:at_idx] if at_idx > 1 else None
            elif "@" in header_first:
                current_pkg = header_first.split("@", 1)[0].strip() or None
            else:
                current_pkg = None
            continue
        if current_pkg:
            vm = _YARN_VERSION_RE.match(raw_line)
            if vm:
                ver = (vm.group(1) or vm.group(2) or vm.group(3) or "").strip()
                if ver:
                    deps.append(_DependencyRecord("npm", current_pkg, ver, rel_path, True))
                current_pkg = None
    return deps


def _parse_requirements_txt(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_SPEC_RE.match(line)
        if match:
            name = _normalize_pypi_name(match.group(1))
            ver = (match.group(2) or "").strip()
            deps.append(_DependencyRecord("pypi", name, ver, rel_path, False))
    return deps


def _parse_toml_lock(text: str, rel_path: str, *, skip_virtual: bool) -> list[_DependencyRecord]:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    packages = doc.get("package")
    if not isinstance(packages, list):
        return []
    deps: list[_DependencyRecord] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        if skip_virtual and isinstance(pkg.get("source"), dict) and pkg["source"].get("virtual"):
            continue
        name = pkg.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        ver = pkg.get("version")
        ver_s = ver.strip() if isinstance(ver, str) else ""
        deps.append(_DependencyRecord("pypi", _normalize_pypi_name(name), ver_s, rel_path, True))
    return deps


def _is_supported_manifest(fname: str) -> bool:
    low = fname.lower()
    if low in {
        "pom.xml",
        "gradle.lockfile",
        "go.mod",
        "go.sum",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "uv.lock",
    }:
        return True
    return low.startswith("requirements") and low.endswith(".txt")


def _scan_dependency_manifests(root: Path, root_resolved: Path) -> list[_DependencyRecord]:
    if not root_resolved.is_dir():
        return []

    records: list[_DependencyRecord] = []
    pom_entries: list[tuple[str, dict[str, str], list[tuple[str, str, str, bool]]]] = []
    shared_maven_props: dict[str, str] = {}
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for fname in sorted(filenames):
            if scanned >= _MAX_MANIFEST_FILES:
                break
            if not _is_supported_manifest(fname):
                continue
            fpath = current / fname
            try:
                rel = fpath.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if _is_test_path(rel):
                continue
            text = _read_text_safe(root, root_resolved, rel, _MAX_MANIFEST_BYTES)
            if text is None:
                continue
            scanned += 1
            low = fname.lower()
            if low == "pom.xml":
                props, raw_deps = _parse_pom_xml_raw(text)
                pom_entries.append((rel, props, raw_deps))
                if rel == "pom.xml":
                    shared_maven_props = {**props, **shared_maven_props}
                else:
                    for k, v in props.items():
                        shared_maven_props.setdefault(k, v)
            elif low == "gradle.lockfile":
                records.extend(_parse_gradle_lockfile(text, rel))
            elif low == "go.mod":
                records.extend(_parse_go_mod(text, rel))
            elif low == "go.sum":
                records.extend(_parse_go_sum(text, rel))
            elif low == "package.json":
                records.extend(_parse_package_json(text, rel))
            elif low == "package-lock.json":
                records.extend(_parse_package_lock_json(text, rel))
            elif low == "pnpm-lock.yaml":
                records.extend(_parse_pnpm_lock_yaml(text, rel))
            elif low == "yarn.lock":
                records.extend(_parse_yarn_lock(text, rel))
            elif low == "poetry.lock":
                records.extend(_parse_toml_lock(text, rel, skip_virtual=False))
            elif low == "uv.lock":
                records.extend(_parse_toml_lock(text, rel, skip_virtual=True))
            elif low.startswith("requirements") and low.endswith(".txt"):
                records.extend(_parse_requirements_txt(text, rel))
        if scanned >= _MAX_MANIFEST_FILES:
            break

    # Resolve Maven properties after collecting parent/root pom.xml properties.
    for rel, props, raw_deps in pom_entries:
        merged_props = {**shared_maven_props, **props}
        for gid, aid, ver, is_managed in raw_deps:
            r_gid = _resolve_maven_prop(gid, merged_props) or gid
            r_aid = _resolve_maven_prop(aid, merged_props) or aid
            r_ver = _resolve_maven_prop(ver, merged_props)
            records.append(_DependencyRecord("maven", f"{r_gid}:{r_aid}", r_ver, rel, is_managed))

    # Deduplicate deterministically while preserving direct (is_transitive=False) precedence.
    dedup: dict[tuple[str, str, str, str], _DependencyRecord] = {}
    for rec in records:
        key = (rec.ecosystem, rec.name, rec.version, rec.manifest_path)
        prev = dedup.get(key)
        if prev is None or (prev.is_transitive and not rec.is_transitive):
            dedup[key] = rec
    return sorted(
        dedup.values(),
        key=lambda r: (r.ecosystem, r.name, r.version, r.manifest_path, r.is_transitive),
    )


def _dep_matches_rule(dep: _DependencyRecord, rule: _GadgetRule) -> bool:
    if dep.ecosystem != rule.ecosystem:
        return False
    name_l = dep.name.lower()
    for pat in rule.dep_matches:
        pat_l = pat.lower()
        if pat_l.startswith(":"):
            if name_l.endswith(pat_l):
                return True
        elif name_l == pat_l:
            return True
    return False


def _compute_entrypoint_reachable_ranges(
    call_supergraph: Any,
    root: Path,
) -> tuple[set[str], dict[str, list[tuple[int, int]]]]:
    reachable_sids, reachable_files = _compute_entrypoint_reachable(call_supergraph, root)
    ranges: dict[str, list[tuple[int, int]]] = defaultdict(list)
    symbols = getattr(call_supergraph, "symbols", None) if call_supergraph is not None else None
    if isinstance(symbols, dict):
        for sid in reachable_sids:
            sym = symbols.get(sid)
            if sym is None:
                continue
            fp = _safe_rel(getattr(sym, "file_path", None), root)
            lo = getattr(sym, "line_start", None)
            hi = getattr(sym, "line_end", None)
            if fp and isinstance(lo, int) and isinstance(hi, int) and lo > 0 and hi >= lo:
                ranges[fp].append((lo, hi))
    return reachable_files, ranges


def _is_sink_entrypoint_reachable(
    rel_path: str,
    line: int,
    reachable_files: set[str],
    reachable_ranges: dict[str, list[tuple[int, int]]],
) -> bool:
    file_ranges = reachable_ranges.get(rel_path)
    if file_ranges:
        return any(lo <= line <= hi for lo, hi in file_ranges)
    return rel_path in reachable_files


def _file_has_import_prefix(
    imports: list[_ImportHit],
    ecosystem: str,
    prefixes: tuple[str, ...],
) -> bool:
    if not prefixes:
        return True
    return any(_import_matches_prefix(ecosystem, h.imported_module, prefixes) for h in imports)


def _aliases_for_prefixes(
    imports: list[_ImportHit],
    ecosystem: str,
    prefixes: tuple[str, ...],
) -> tuple[list[str], set[str]]:
    """Return (qualifier_aliases, destructured_call_names) bound from matching imports."""
    aliases: list[str] = []
    destructured: set[str] = set()
    for h in imports:
        if not _import_matches_prefix(ecosystem, h.imported_module, prefixes):
            continue
        bound, _ = _local_identifiers_for_import(h, ecosystem)
        if ecosystem == "npm" and h.imported_name and h.imported_name not in {"*", "default"}:
            destructured.update(bound)
        elif ecosystem == "pypi" and h.imported_name and h.imported_name not in {"*"}:
            destructured.update(bound)
        else:
            aliases.extend(bound)
    return list(dict.fromkeys(aliases)), destructured


def _scan_source_for_gadget_sinks(
    root: Path,
    root_resolved: Path,
    file_cache: dict[str, list[str] | None],
) -> dict[str, list[_SinkHit]]:
    if not root_resolved.is_dir():
        return {}
    all_langs: set[str] = set()
    for rule in _GADGET_RULES:
        all_langs.update(rule.languages)

    hits_by_rule: dict[str, list[_SinkHit]] = defaultdict(list)
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for fname in sorted(filenames):
            if scanned >= _MAX_SOURCE_FILES:
                return hits_by_rule
            lang = _EXT_TO_LANG.get(PurePosixPath(fname).suffix.lower())
            if not lang or lang not in all_langs:
                continue
            fpath = current / fname
            try:
                rel = fpath.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if _is_test_path(rel):
                continue
            lines = _read_lines_safe(root, root_resolved, rel, file_cache)
            if lines is None:
                continue
            scanned += 1
            imports = _extract_imports_regex(rel, lang, lines)
            file_blob = "\n".join(
                ln for ln in lines if ln.strip() and not _is_comment_line(lang, ln)
            )
            java_safe_yaml = (
                lang in {"java", "kotlin"}
                and bool(_JAVA_SAFE_YAML_RE.search(file_blob))
                and not _JAVA_UNSAFE_YAML_CTOR_RE.search(file_blob)
            )
            java_safe_spel = (
                lang in {"java", "kotlin"}
                and bool(_JAVA_SIMPLE_EVAL_CTX_RE.search(file_blob))
                and not _JAVA_STD_EVAL_CTX_RE.search(file_blob)
            )

            # Precompute alias regexes for alias-sensitive ecosystems.
            py_yaml_aliases, _ = _aliases_for_prefixes(imports, "pypi", ("yaml",))
            py_pickle_aliases, py_pickle_names = _aliases_for_prefixes(
                imports, "pypi", ("pickle", "cPickle", "_pickle")
            )
            py_jp_aliases, py_jp_names = _aliases_for_prefixes(imports, "pypi", ("jsonpickle",))
            npm_lodash_aliases, npm_lodash_names = _aliases_for_prefixes(
                imports, "npm", ("lodash",)
            )
            npm_ser_aliases, npm_ser_names = _aliases_for_prefixes(
                imports, "npm", ("node-serialize",)
            )
            go_tmpl_aliases, _ = _aliases_for_prefixes(imports, "go", ("text/template",))
            go_yaml2_aliases, _ = _aliases_for_prefixes(imports, "go", ("gopkg.in/yaml.v2",))
            go_yaml3_aliases, _ = _aliases_for_prefixes(imports, "go", ("gopkg.in/yaml.v3",))
            go_exec_aliases, _ = _aliases_for_prefixes(imports, "go", ("os/exec",))

            for idx, line in enumerate(lines, 1):
                if not line.strip() or _is_comment_line(lang, line) or _is_import_line(lang, line):
                    continue
                if line.count("(") > line.count(")"):
                    call_window = " ".join(lines[idx - 1 : min(len(lines), idx + 3)])
                else:
                    call_window = line

                for rule in _GADGET_RULES:
                    if lang not in rule.languages:
                        continue
                    matched = False
                    via_gadget_only = False

                    if rule.gadget_id == "pypi:pyyaml":
                        if _PY_SAFE_LOADER_RE.search(call_window):
                            continue
                        if py_yaml_aliases:
                            alt = "|".join(re.escape(a) for a in py_yaml_aliases)
                            if re.search(
                                rf"\b(?:{alt})\.(?:load|load_all|unsafe_load|full_load)\s*\(", line
                            ):
                                matched = True
                        elif any(p.search(line) for p in rule.sink_patterns):
                            matched = True
                    elif rule.gadget_id == "pypi:pickle":
                        if py_pickle_aliases:
                            alt = "|".join(re.escape(a) for a in py_pickle_aliases)
                            if re.search(rf"\b(?:{alt})\.(?:loads?|Unpickler)\s*\(", line):
                                matched = True
                        if not matched and py_pickle_names & {"load", "loads", "Unpickler"}:
                            names_alt = "|".join(
                                re.escape(n)
                                for n in (py_pickle_names & {"load", "loads", "Unpickler"})
                            )
                            if re.search(rf"(?<![A-Za-z0-9_.])(?:{names_alt})\s*\(", line):
                                matched = True
                        if not matched and any(p.search(line) for p in rule.sink_patterns):
                            matched = True
                    elif rule.gadget_id == "pypi:jsonpickle":
                        if py_jp_aliases:
                            alt = "|".join(re.escape(a) for a in py_jp_aliases)
                            if re.search(rf"\b(?:{alt})\.(?:decode|loads)\s*\(", line):
                                matched = True
                        if not matched and py_jp_names & {"decode", "loads"}:
                            names_alt = "|".join(
                                re.escape(n) for n in (py_jp_names & {"decode", "loads"})
                            )
                            if re.search(rf"(?<![A-Za-z0-9_.])(?:{names_alt})\s*\(", line):
                                matched = True
                        if not matched and any(p.search(line) for p in rule.sink_patterns):
                            matched = True
                    elif rule.gadget_id == "npm:lodash":
                        if npm_lodash_aliases:
                            alt = "|".join(re.escape(a) for a in npm_lodash_aliases)
                            if re.search(
                                rf"(?<![A-Za-z0-9_$.])(?:{alt})\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep|template)\s*\(",
                                line,
                            ):
                                matched = True
                        polluting_names = npm_lodash_names & {
                            "merge",
                            "mergeWith",
                            "defaultsDeep",
                            "set",
                            "setWith",
                            "zipObjectDeep",
                            "template",
                        }
                        if not matched and polluting_names:
                            alt = "|".join(re.escape(n) for n in polluting_names)
                            if re.search(rf"(?<![A-Za-z0-9_$.])(?:{alt})\s*\(", line):
                                matched = True
                        if not matched and any(p.search(line) for p in rule.sink_patterns):
                            matched = True
                    elif rule.gadget_id == "npm:node-serialize":
                        if npm_ser_aliases:
                            alt = "|".join(re.escape(a) for a in npm_ser_aliases)
                            if re.search(rf"(?<![A-Za-z0-9_$.])(?:{alt})\.unserialize\s*\(", line):
                                matched = True
                        if not matched and "unserialize" in npm_ser_names:
                            if re.search(r"(?<![A-Za-z0-9_$.])unserialize\s*\(", line):
                                matched = True
                        if not matched and any(p.search(line) for p in rule.sink_patterns):
                            matched = True
                    elif rule.gadget_id == "go:text/template":
                        if go_tmpl_aliases:
                            alt = "|".join(re.escape(a) for a in go_tmpl_aliases)
                            if re.search(
                                rf"\b(?:{alt})\.(?:New|ParseFiles|ParseGlob|Must)\s*\(", line
                            ):
                                matched = True
                                via_gadget_only = True
                    elif rule.gadget_id == "go:gopkg.in/yaml.v2":
                        if go_yaml2_aliases:
                            alt = "|".join(re.escape(a) for a in go_yaml2_aliases)
                            if re.search(rf"\b(?:{alt})\.(?:Unmarshal|NewDecoder)\s*\(", line):
                                matched = True
                    elif rule.gadget_id == "go:gopkg.in/yaml.v3":
                        if go_yaml3_aliases:
                            alt = "|".join(re.escape(a) for a in go_yaml3_aliases)
                            if re.search(rf"\b(?:{alt})\.(?:Unmarshal|NewDecoder)\s*\(", line):
                                matched = True
                    elif rule.gadget_id == "go:os/exec":
                        if go_exec_aliases:
                            alt = "|".join(re.escape(a) for a in go_exec_aliases)
                            if re.search(rf"\b(?:{alt})\.(?:Command|CommandContext)\s*\(", line):
                                matched = True
                                via_gadget_only = True
                    else:
                        if rule.gadget_id == "maven:org.yaml:snakeyaml" and (
                            java_safe_yaml or _JAVA_SAFE_YAML_RE.search(call_window)
                        ):
                            continue
                        if (
                            rule.gadget_id == "maven:org.springframework:spring-expression"
                            and java_safe_spel
                            and ".parseExpression(" in line
                        ):
                            continue
                        if any(p.search(line) for p in rule.sink_patterns):
                            matched = True
                        elif rule.gadget_only_patterns and _file_has_import_prefix(
                            imports, rule.ecosystem, rule.gadget_import_prefixes
                        ):
                            if any(p.search(line) for p in rule.gadget_only_patterns):
                                matched = True
                                via_gadget_only = rule.gadget_id != "pypi:jinja2"

                    if matched:
                        hits_by_rule[rule.gadget_id].append(
                            _SinkHit(file_path=rel, line=idx, via_gadget_only=via_gadget_only)
                        )
    return hits_by_rule


def _extract_signal_fields(sig: Any, root: Path) -> tuple[str, int, str, str] | None:
    if isinstance(sig, dict):
        raw_fp = sig.get("file_path")
        raw_line = sig.get("line_start") or sig.get("line") or 1
        sig_id = str(sig.get("signal_id") or "")
        rule_id = str(sig.get("rule_id") or "")
        message = str(sig.get("message") or "")
        snippet = str(sig.get("snippet") or "")
    else:
        raw_fp = getattr(sig, "file_path", None)
        raw_line = getattr(sig, "line_start", None) or getattr(sig, "line", None) or 1
        sig_id = str(getattr(sig, "signal_id", None) or "")
        rule_id = str(getattr(sig, "rule_id", None) or "")
        message = str(getattr(sig, "message", None) or "")
        snippet = str(getattr(sig, "snippet", None) or "")
    rel = _safe_rel(raw_fp, root)
    if not rel or _is_test_path(rel):
        return None
    try:
        line = max(1, int(raw_line))
    except (TypeError, ValueError):
        line = 1
    combined = f"{rule_id}\n{message}\n{snippet}"
    return rel, line, sig_id, combined


def _match_sast_signals_for_gadgets(
    sast_signals: Iterable[Any],
    root: Path,
) -> dict[str, list[_SinkHit]]:
    hits_by_rule: dict[str, list[_SinkHit]] = defaultdict(list)
    for sig in sast_signals or ():
        parsed = _extract_signal_fields(sig, root)
        if parsed is None:
            continue
        rel, line, sig_id, text = parsed
        text_l = text.lower()
        lang = _EXT_TO_LANG.get(PurePosixPath(rel).suffix.lower())
        for rule in _GADGET_RULES:
            if lang and lang not in rule.languages:
                continue
            kw_hit = any(kw in text_l for kw in rule.signal_keywords)
            pat_hit = any(p.search(text) for p in rule.sink_patterns)
            if kw_hit or pat_hit:
                hits_by_rule[rule.gadget_id].append(
                    _SinkHit(
                        file_path=rel,
                        line=line,
                        signal_id=sig_id or None,
                        via_gadget_only=False,
                    )
                )
    return hits_by_rule


def _build_evidence_lists(
    hits: list[_SinkHit],
    reachable_files: set[str],
    reachable_ranges: dict[str, list[tuple[int, int]]],
) -> tuple[list[str], list[str], bool]:
    ep_refs: list[str] = []
    other_refs: list[str] = []
    sig_ids: list[str] = []
    for h in sorted(hits, key=lambda x: (x.file_path, x.line, x.signal_id or "")):
        ref = f"{h.file_path}:{h.line}"
        is_ep = _is_sink_entrypoint_reachable(
            h.file_path, h.line, reachable_files, reachable_ranges
        )
        if is_ep:
            if ref not in ep_refs:
                ep_refs.append(ref)
        elif ref not in other_refs:
            other_refs.append(ref)
        if h.signal_id and h.signal_id not in sig_ids:
            sig_ids.append(h.signal_id)
    refs = [*ep_refs, *other_refs][:_MAX_EVIDENCE_REFS]
    return refs, sig_ids[:_MAX_EVIDENCE_REFS], bool(ep_refs)


def analyze_gadget_reachability(
    repo_root: Path,
    call_supergraph: Any = None,
    sast_signals: Iterable[Any] = (),
) -> dict[str, Any]:
    """Cross-reference manifests/lockfiles against gadget sinks, CallSupergraph, and SAST signals."""
    root_path = Path(repo_root)
    root_resolved = root_path.resolve(strict=False)
    file_cache: dict[str, list[str] | None] = {}

    deps = _scan_dependency_manifests(root_path, root_resolved)
    sink_hits = _scan_source_for_gadget_sinks(root_path, root_resolved, file_cache)
    signal_hits = _match_sast_signals_for_gadgets(sast_signals, root_path)
    reachable_files, reachable_ranges = _compute_entrypoint_reachable_ranges(
        call_supergraph, root_path
    )

    # Merge disk sink hits and SAST signal hits per gadget rule.
    all_hits: dict[str, list[_SinkHit]] = defaultdict(list)
    for gid, hits in sink_hits.items():
        all_hits[gid].extend(hits)
    for gid, hits in signal_hits.items():
        all_hits[gid].extend(hits)

    matched_sink_keys: set[tuple[str, str, int]] = set()
    gadgets: list[dict[str, Any]] = []
    ecosystems: set[str] = {d.ecosystem for d in deps}

    # Pass 1: evaluate present manifest/lockfile gadgets and active stdlib gadgets.
    for rule in _GADGET_RULES:
        matching_deps = [d for d in deps if _dep_matches_rule(d, rule)]
        rule_hits = all_hits.get(rule.gadget_id, [])

        if rule.is_stdlib:
            if not rule_hits:
                continue
            refs, sig_ids, is_ep = _build_evidence_lists(
                rule_hits, reachable_files, reachable_ranges
            )
            ecosystems.add(rule.ecosystem)
            for h in rule_hits:
                matched_sink_keys.add((rule.sink_family, h.file_path, h.line))
            scope_note = "entrypoint-reachable" if is_ep else "present in non-test source"
            gadgets.append(
                {
                    "gadget_id": rule.gadget_id,
                    "ecosystem": rule.ecosystem,
                    "package": rule.canonical_package,
                    "version": "stdlib",
                    "classification": "gadget_chain_reachable",
                    "cwe_id": rule.cwe_id,
                    "sink_family": rule.sink_family,
                    "is_stdlib": True,
                    "is_transitive": False,
                    "manifest_paths": [],
                    "sink_evidence": refs,
                    "signal_ids": sig_ids,
                    "entrypoint_reachable": is_ep,
                    "reason": _sanitize_text(
                        f"Stdlib gadget '{rule.canonical_package}' sink is {scope_note} ({', '.join(refs[:3])}).",
                        root_path,
                    ),
                }
            )
            continue

        if not matching_deps:
            continue

        manifests = sorted({d.manifest_path for d in matching_deps})
        versions = sorted({d.version for d in matching_deps if d.version})
        version_str = versions[0] if versions else ""
        is_transitive = all(d.is_transitive for d in matching_deps)
        ecosystems.add(rule.ecosystem)

        if rule_hits:
            refs, sig_ids, is_ep = _build_evidence_lists(
                rule_hits, reachable_files, reachable_ranges
            )
            for h in rule_hits:
                matched_sink_keys.add((rule.sink_family, h.file_path, h.line))
            scope_note = "entrypoint-reachable" if is_ep else "present in non-test source"
            gadgets.append(
                {
                    "gadget_id": rule.gadget_id,
                    "ecosystem": rule.ecosystem,
                    "package": rule.canonical_package,
                    "version": version_str,
                    "classification": "gadget_chain_reachable",
                    "cwe_id": rule.cwe_id,
                    "sink_family": rule.sink_family,
                    "is_stdlib": False,
                    "is_transitive": is_transitive,
                    "manifest_paths": manifests,
                    "sink_evidence": refs,
                    "signal_ids": sig_ids,
                    "entrypoint_reachable": is_ep,
                    "reason": _sanitize_text(
                        f"Gadget dependency '{rule.canonical_package}' is declared in {', '.join(manifests[:2])} and matching sink is {scope_note} ({', '.join(refs[:3])}).",
                        root_path,
                    ),
                }
            )
        else:
            dep_kind = "transitive" if is_transitive else "declared"
            gadgets.append(
                {
                    "gadget_id": rule.gadget_id,
                    "ecosystem": rule.ecosystem,
                    "package": rule.canonical_package,
                    "version": version_str,
                    "classification": "unused_transitive_dep",
                    "cwe_id": rule.cwe_id,
                    "sink_family": rule.sink_family,
                    "is_stdlib": False,
                    "is_transitive": is_transitive,
                    "manifest_paths": manifests,
                    "sink_evidence": [],
                    "signal_ids": [],
                    "entrypoint_reachable": False,
                    "reason": _sanitize_text(
                        f"Gadget dependency '{rule.canonical_package}' is {dep_kind} in {', '.join(manifests[:2])} with zero matching sink usage in non-test source.",
                        root_path,
                    ),
                }
            )

    # Pass 2: group remaining unmatched dangerous sinks by (ecosystem, sink_family).
    unmatched_by_family: dict[tuple[str, str], tuple[_GadgetRule, list[_SinkHit]]] = {}
    for rule in _GADGET_RULES:
        if rule.is_stdlib:
            continue
        remaining = [
            h
            for h in all_hits.get(rule.gadget_id, [])
            if not h.via_gadget_only
            and (rule.sink_family, h.file_path, h.line) not in matched_sink_keys
        ]
        if not remaining:
            continue
        fam_key = (rule.ecosystem, rule.sink_family)
        if fam_key not in unmatched_by_family:
            unmatched_by_family[fam_key] = (rule, [])
        unmatched_by_family[fam_key][1].extend(remaining)

    for (eco, sink_family), (rule, hits) in sorted(unmatched_by_family.items()):
        # Also handle go:gopkg.in/yaml.v2/v3 when imported in source without go.mod/go.sum entry.
        refs, sig_ids, is_ep = _build_evidence_lists(hits, reachable_files, reachable_ranges)
        ecosystems.add(eco)
        gadgets.append(
            {
                "gadget_id": f"{eco}:sink:{sink_family}",
                "ecosystem": eco,
                "package": "",
                "version": "",
                "classification": "sink_without_known_gadget",
                "cwe_id": rule.cwe_id,
                "sink_family": sink_family,
                "is_stdlib": False,
                "is_transitive": False,
                "manifest_paths": [],
                "sink_evidence": refs,
                "signal_ids": sig_ids,
                "entrypoint_reachable": is_ep,
                "reason": _sanitize_text(
                    f"Dangerous sink family '{sink_family}' is present ({', '.join(refs[:3])}), with no matching gadget dependency detected in scanned manifests/lockfiles.",
                    root_path,
                ),
            }
        )

    gadgets.sort(
        key=lambda g: (
            _CLASSIFICATION_ORDER.get(g["classification"], 9),
            g["ecosystem"],
            g["package"],
            g["sink_family"],
            g["gadget_id"],
        )
    )

    summary = {
        "gadget_chain_reachable": sum(
            1 for g in gadgets if g["classification"] == "gadget_chain_reachable"
        ),
        "sink_without_known_gadget": sum(
            1 for g in gadgets if g["classification"] == "sink_without_known_gadget"
        ),
        "unused_transitive_dep": sum(
            1 for g in gadgets if g["classification"] == "unused_transitive_dep"
        ),
        "ecosystems": sorted(ecosystems),
    }

    return {
        "dependencies_scanned": [
            {
                "ecosystem": d.ecosystem,
                "name": d.name,
                "version": d.version,
                "manifest_path": d.manifest_path,
                "is_transitive": d.is_transitive,
            }
            for d in deps
        ],
        "gadgets": gadgets,
        "summary": summary,
    }


__all__ = ["analyze_gadget_reachability", "classify_cve_reachability"]
