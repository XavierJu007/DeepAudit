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

import os
import re
import stat
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

_MAX_SOURCE_FILES = 1500
_MAX_SOURCE_BYTES = 512 * 1024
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


__all__ = ["classify_cve_reachability"]
