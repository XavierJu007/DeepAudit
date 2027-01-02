"""Shared constants, regex patterns, dataclasses, and spec helpers for Reachable SCA."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from app.utils.redaction import redact_secrets

from . import _FACADE_MODULE, _rss_attr

logger = logging.getLogger(_FACADE_MODULE)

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
    r"""^\s*+(?:import|export)\s++([^'";\s][^'";]*?(?<!\s))\s++from\s++['"]([^'"]+)['"]""",
)
_JS_SIDE_EFFECT_IMPORT_RE = re.compile(r"""^\s*import\s+['"]([^'"]+)['"]""")
_JS_REQUIRE_ASSIGN_RE = re.compile(
    r"""(?:const|let|var)\s+(\{[^}{]+\}|[A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"""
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


@dataclass
class _FileImportRecord:
    lang: str
    file_path: str
    imports: list[tuple[str, int, str]]  # (module, line, snippet)
    invoked_symbols: dict[str, list[tuple[str, int, str]]]  # module -> [(sym, line, snippet)]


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
    redact_fn = _rss_attr("redact_secrets", redact_secrets)
    max_chars = int(_rss_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS))
    redacted = str(redact_fn(text.strip()))
    return redacted[:max_chars]
