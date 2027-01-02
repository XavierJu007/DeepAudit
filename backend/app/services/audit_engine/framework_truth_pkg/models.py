"""Core models, secret redaction, path normalization, and shared utilities."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from . import _ft_attr

ConflictCode = Literal[
    "credential_mismatch",
    "catch_all_auth_contradiction",
    "default_disabled_high_claim",
    "config_value_mismatch",
]
SqlBindingKind = Literal["interpolated", "parameterized"]

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".gradle",
        ".mvn",
        ".idea",
        "vendor",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
    }
)
_MAX_FILE_BYTES = 512 * 1024
_MAX_SCAN_FILES = 5000
_MAX_SQL_SITES = 200
_MAX_SNIPPET_CHARS = 200
_HIGH_SEVERITIES = frozenset({"medium", "high", "critical"})

_SECRET_KEY_RE = re.compile(
    r"(?:password|passwd|pwd|secret|token|cipher[_-]?key|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|"
    r"client[_-]?secret|auth[_-]?key)",
    re.IGNORECASE,
)
_ENV_PLACEHOLDER_RE = re.compile(r"^\$\{[^}]+\}$|^%\{[^}]+\}$|^<[^>]+>$")

# Feature vs defense flag classification for default_disabled_high_claim.
_FEATURE_FLAG_TOKENS = (
    "allowoverwrite",
    "statviewservlet",
    "django.debug",
    "flask.debug",
    "h2console",
    "swagger",
    "springdoc",
    "actuator",
)
_DEFENSE_FLAG_TOKENS = (
    "captcha",
    "csrf",
    "xss",
    "autoescape",
    "helmet",
    "validation_pipe",
    "app_guard",
    "html_template",
    "cors",
)

_AUTH_MW_RE = re.compile(
    r"(?:auth|jwt|oauth|session[-_]?auth|require[-_]?session|check[-_]?session|"
    r"login|verify|guard|perm|rbac|acl|protect|credential|token|basic)",
    re.IGNORECASE,
)


def _norm_key(key: str) -> str:
    return re.sub(r"[-_.]", "", key).lower()


def _is_secret_key(key: str) -> bool:
    leaf = key.rsplit(".", 1)[-1]
    return bool(_ft_attr("_SECRET_KEY_RE", _SECRET_KEY_RE).search(leaf))


def _digest_value(value: str, salt: str) -> str:
    if salt:
        return hmac.new(salt.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _mask_value(raw: str, *, is_secret: bool) -> str:
    if not is_secret:
        return raw if len(raw) <= 120 else f"{raw[:117]}..."
    if not raw:
        return "[EMPTY]"
    return f"[REDACTED len={len(raw)}]"


def _scalar_to_str_and_bool(value: Any) -> tuple[str, bool | None]:
    if isinstance(value, bool):
        return ("true" if value else "false"), value
    if value is None:
        return "", None
    if isinstance(value, (int, float)):
        return str(value), None
    text = str(value).strip()
    lower = text.lower()
    if lower == "true":
        return "true", True
    if lower == "false":
        return "false", False
    return text, None


def _make_config_fact(
    *,
    key: str,
    raw_value: Any,
    file_path: str,
    line_start: int,
    framework: str,
    force_secret: bool | None = None,
) -> ConfigFact:
    text, raw_bool = _ft_attr("_scalar_to_str_and_bool", _scalar_to_str_and_bool)(raw_value)
    is_placeholder = (
        bool(_ft_attr("_ENV_PLACEHOLDER_RE", _ENV_PLACEHOLDER_RE).match(text)) if text else False
    )
    is_secret = (
        force_secret
        if force_secret is not None
        else (
            _ft_attr("_is_secret_key", _is_secret_key)(key)
            and not is_placeholder
            and raw_bool is None
        )
    )
    salt = secrets.token_hex(16)
    return _ft_attr("ConfigFact", ConfigFact)(
        key=key,
        value_masked=_ft_attr("_mask_value", _mask_value)(text, is_secret=is_secret),
        value_hash=_ft_attr("_digest_value", _digest_value)(text, salt),
        is_secret=is_secret,
        file_path=file_path,
        line_start=line_start,
        framework=framework,
        raw_bool=raw_bool,
        _salt=salt,
    )


@dataclass
class ConfigFact:
    """Single extracted framework configuration fact with secret-safe serialization."""

    key: str
    value_masked: str
    value_hash: str
    is_secret: bool
    file_path: str
    line_start: int
    framework: str
    raw_bool: bool | None = None
    _salt: str = field(default="", repr=False, compare=False)

    def matches_value(self, candidate: str) -> bool:
        """Compare a candidate string against this fact using its salted digest."""
        digest = _ft_attr("_digest_value", _digest_value)(candidate, self._salt)
        return hmac.compare_digest(self.value_hash, digest)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "value_masked": self.value_masked,
            "value_hash": self.value_hash,
            "is_secret": self.is_secret,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "framework": self.framework,
            "raw_bool": self.raw_bool,
        }


@dataclass
class FilterRule:
    """Global or path-scoped authentication/middleware filter rule."""

    pattern: str
    expression: str
    auth_required: bool
    file_path: str
    line_start: int
    framework: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "pattern": self.pattern,
            "expression": self.expression,
            "auth_required": self.auth_required,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "framework": self.framework,
        }


@dataclass
class SqlBindingSite:
    """MyBatis XML SQL binding site distinguishing ``${}`` vs ``#{}``."""

    file_path: str
    line_start: int
    kind: SqlBindingKind
    snippet: str

    def to_public_dict(self) -> dict[str, Any]:
        max_chars = _ft_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
        return {
            "file_path": self.file_path,
            "line_start": self.line_start,
            "kind": self.kind,
            "snippet": self.snippet[:max_chars],
        }


@dataclass
class TruthConflict:
    """Conflict detected when a finding contradicts repository ground truth."""

    code: ConflictCode
    severity: str
    message: str
    file_path: str
    line_start: int
    expected_summary: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "expected_summary": self.expected_summary,
        }


@dataclass
class FrameworkTruthTable:
    """Aggregated deterministic ground-truth facts for a target repository."""

    frameworks: list[str] = field(default_factory=list)
    config_facts: list[ConfigFact] = field(default_factory=list)
    filter_rules: list[FilterRule] = field(default_factory=list)
    anonymous_paths: list[str] = field(default_factory=list)
    sql_binding_sites: list[SqlBindingSite] = field(default_factory=list)
    feature_flags: dict[str, dict[str, Any]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_public_dict(self) -> dict[str, Any]:
        """Return a strictly secret-redacted dictionary representation."""
        return {
            "frameworks": list(self.frameworks),
            "config_facts": [fact.to_public_dict() for fact in self.config_facts],
            "filter_rules": [rule.to_public_dict() for rule in self.filter_rules],
            "anonymous_paths": list(self.anonymous_paths),
            "sql_binding_sites": [site.to_public_dict() for site in self.sql_binding_sites],
            "feature_flags": {k: dict(v) for k, v in sorted(self.feature_flags.items())},
            "notes": list(self.notes),
        }


def _strip_c_comments(text: str) -> str:
    """Replace ``//`` and ``/* ... */`` comments with spaces while keeping newlines."""

    def _blank(match: re.Match[str]) -> str:
        s = match.group(0)
        if s[0] in ("'", '"', "`"):
            return s
        return re.sub(r"[^\n]", " ", s)

    pattern = re.compile(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/'
    )
    return pattern.sub(_blank, text)


def _strip_xml_comments(text: str) -> str:
    def _blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    return re.sub(r"<!--[\s\S]*?-->", _blank, text)


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _read_text_safe(path: Path, root_resolved: Path) -> str | None:
    max_bytes = _ft_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES)
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
            return None
        if resolved.stat().st_size > max_bytes:
            return None
        return resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _iter_repo_files(repo_root: Path) -> list[tuple[Path, str]]:
    skip_dirs = _ft_attr("_SKIP_DIRS", _SKIP_DIRS)
    max_scan_files = _ft_attr("_MAX_SCAN_FILES", _MAX_SCAN_FILES)
    root_resolved = repo_root.resolve()
    items: list[tuple[Path, str]] = []
    for current_dir, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        cur_path = Path(current_dir)
        for name in sorted(filenames):
            full = cur_path / name
            try:
                if not full.resolve().is_relative_to(root_resolved):
                    continue
            except OSError:
                continue
            rel = full.relative_to(repo_root).as_posix()
            items.append((full, rel))
            if len(items) >= max_scan_files:
                return sorted(items, key=lambda pair: pair[1])
    return sorted(items, key=lambda pair: pair[1])


def _normalize_path(path: str) -> str:
    p = path.strip()
    if not p:
        return "/"
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"/{2,}", "/", p)
    return p


def _join_route_paths(prefix: str, suffix: str) -> str:
    norm_fn = _ft_attr("_normalize_path", _normalize_path)
    base = prefix.strip().rstrip("/")
    tail = suffix.strip().lstrip("/")
    if not base and not tail:
        return "/"
    if not base:
        return norm_fn(tail)
    if not tail:
        return norm_fn(base)
    return norm_fn(f"{base}/{tail}")


def _ant_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    norm = _ft_attr("_normalize_path", _normalize_path)(pattern)
    if norm == "/**":
        return re.compile(r"^/.*$")
    parts: list[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        if norm.startswith("/**", i) and (i + 3 == n or norm[i + 3] == "/"):
            parts.append("(?:/.*)?")
            i += 3
        elif norm.startswith("**", i):
            parts.append(".*")
            i += 2
        elif norm[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(norm[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _path_matches_pattern(path: str, pattern: str) -> bool:
    regex = _ft_attr("_ant_pattern_to_regex", _ant_pattern_to_regex)(pattern)
    norm = _ft_attr("_normalize_path", _normalize_path)(path)
    return bool(regex.match(norm))


def _classify_flag_kind(flag_key: str) -> Literal["feature", "defense"]:
    norm = flag_key.lower()
    if any(tok in norm for tok in _ft_attr("_DEFENSE_FLAG_TOKENS", _DEFENSE_FLAG_TOKENS)):
        return "defense"
    if any(tok in norm for tok in _ft_attr("_FEATURE_FLAG_TOKENS", _FEATURE_FLAG_TOKENS)):
        return "feature"
    return "feature"


def _record_feature_flag(
    table: FrameworkTruthTable,
    key: str,
    enabled: bool,
    *,
    file_path: str,
    line_start: int,
    framework: str,
    kind: Literal["feature", "defense"] | None = None,
    detail: str | None = None,
) -> None:
    entry: dict[str, Any] = {
        "enabled": enabled,
        "kind": kind or _ft_attr("_classify_flag_kind", _classify_flag_kind)(key),
        "file_path": file_path,
        "line_start": line_start,
        "framework": framework,
    }
    if detail is not None:
        entry["detail"] = detail
    table.feature_flags[key] = entry


def _split_top_level_args(args_text: str) -> list[str]:
    """Split a call's argument list on top-level commas, respecting parens/quotes."""
    parts: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    i = 0
    while i < len(args_text):
        ch = args_text[i]
        if quote:
            if ch == "\\" and i + 1 < len(args_text):
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            chunk = args_text[start:i].strip()
            if chunk:
                parts.append(chunk)
            start = i + 1
        i += 1
    tail = args_text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _iter_balanced_call_args(text: str, call_re: re.Pattern[str]) -> Iterable[tuple[int, str]]:
    """Yield ``(offset, args_text)`` for each call up to its matching closing paren."""
    for match in call_re.finditer(text):
        start = match.end()
        depth = 1
        i = start
        quote: str | None = None
        limit = min(len(text), start + 1200)
        while i < limit and depth > 0:
            ch = text[i]
            if quote:
                if ch == "\\" and i + 1 < limit:
                    i += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in ("'", '"', "`"):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        if depth == 0:
            yield match.start(), text[start : i - 1].strip()


def _record_permissive_cors(
    table: FrameworkTruthTable,
    *,
    framework: str,
    rel_path: str,
    line_no: int,
    allow_credentials: bool,
    detail: str,
    note: str,
) -> None:
    make_fact = _ft_attr("_make_config_fact", _make_config_fact)
    table.config_facts.append(
        make_fact(
            key=f"{framework}.cors.allow_origins",
            raw_value="*",
            file_path=rel_path,
            line_start=line_no,
            framework=framework,
            force_secret=False,
        )
    )
    if allow_credentials:
        table.config_facts.append(
            make_fact(
                key=f"{framework}.cors.allow_credentials",
                raw_value=True,
                file_path=rel_path,
                line_start=line_no,
                framework=framework,
                force_secret=False,
            )
        )
        flag_key = f"{framework}.cors.wildcard_credentials"
    else:
        flag_key = f"{framework}.cors.permissive_default"
    _ft_attr("_record_feature_flag", _record_feature_flag)(
        table,
        flag_key,
        True,
        file_path=rel_path,
        line_start=line_no,
        framework=framework,
        kind="feature",
        detail=detail,
    )
    table.notes.append(note)
