"""Deterministic Framework Ground-Truth Layer for ShadowLens audit agents.

Extracts verifiable framework configuration facts, global auth filter rules,
anonymous endpoint paths, feature flags, and MyBatis SQL binding sites from
local repositories across Java, Python, Go, and Node/TS stacks.

Self-contained module (stdlib + PyYAML only; zero internal ``audit_engine``
imports) to preserve the zero-cycle import invariant. Secret values are never
retained in plaintext, echoed in conflict messages, or serialized in public
dicts or prompt digests; credential comparisons use per-fact salted HMAC-SHA256
digests.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import yaml

if TYPE_CHECKING:
    from .blackboard.models import SastSignal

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

# Relaxed normalized suffixes (lowercase, no separators) for Java config filtering.
_JAVA_CONFIG_EXACT_SUFFIXES = (
    "allowoverwrite",
    "autoremovepre",
    "tableprefix",
    "captchaenabled",
    "captchatype",
    "cipherkey",
    "httponly",
    "secure",
    "maxage",
    "loginurl",
    "unauthorizedurl",
    "loginusername",
    "loginpassword",
    "resetenable",
    "urlpatterns",
    "urlpattern",
    "excludes",
    "exclusions",
    "allow",
    "deny",
    "profilesactive",
    "contextpath",
    "exposureinclude",
)
_JAVA_CONFIG_SCOPES = (
    "statviewservlet",
    "webstatfilter",
    "csrf",
    "xss",
    "shiro",
    "druid",
    "gen",
    "h2console",
    "swagger",
    "springdoc",
    "ssl",
)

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
_SHIRO_AUTH_TOKENS = frozenset(
    {"authc", "user", "authcbasic", "jwt", "roles", "perms", "oauth", "oauth2", "ssl", "rest"}
)
_JAVA_MAP_PUT_RE = re.compile(
    r"\b(?:put|addPathDefinition)\s*\(\s*\"([^\"]+)\"\s*,\s*\"([^\"]+)\"\s*\)"
)
_JAVA_CLASS_MAPPING_RE = re.compile(
    r"@RequestMapping\s*\(([^)]*)\)",
    re.DOTALL,
)
_JAVA_METHOD_ANNOT_RE = re.compile(
    r"((?:@[A-Za-z_]\w*(?:\s*\([^)]*\))?\s*)+)"
    r"(?:public|protected|private)\s+[\w<>\[\], ?]+\s+\w+\s*\(",
    re.DOTALL,
)
_JAVA_MAPPING_VALUE_RE = re.compile(
    r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping(?:\s*\(([^)]*)\))?",
    re.DOTALL,
)
_JAVA_ANON_RE = re.compile(r"@(?:Anonymous|AnonymousAccess|PermitAll)\b")
_JAVA_QUOTED_STR_RE = re.compile(r'"([^"]*)"')
_SPRING_MATCHER_RE = re.compile(
    r"\.(?:requestMatchers|antMatchers|mvcMatchers)\s*\(([^)]*)\)\s*\."
    r"(permitAll|authenticated|denyAll|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\s*\(",
    re.DOTALL,
)
_SPRING_ANY_REQ_RE = re.compile(
    r"\.anyRequest\s*\(\s*\)\s*\.(permitAll|authenticated|denyAll|hasRole|hasAuthority)\s*\("
)
_SPRING_CSRF_DISABLE_RE = re.compile(
    r"\.csrf\s*\(\s*(?:[A-Za-z_]\w*\s*->\s*[A-Za-z_]\w*\.disable\s*\(\s*\)|AbstractHttpConfigurer\s*::\s*disable)\s*\)"
    r"|\.csrf\s*\(\s*\)\s*\.disable\s*\(\s*\)"
)
_SERVLET_REG_RE = re.compile(r"new\s+StatViewServlet\s*\(\s*\)\s*,\s*\"([^\"]+)\"")
_MYBATIS_INTERP_RE = re.compile(r"\$\{[^}]+\}")
_MYBATIS_PARAM_RE = re.compile(r"#\{[^}]+\}")

_GO_USE_CALL_RE = re.compile(r"\b\w+\.Use\s*\(")
_GO_TEMPLATE_IMPORT_RE = re.compile(r'"(html/template|text/template)"')
_GO_SERVER_BLOCK_RE = re.compile(r"&?http\.Server\s*\{([^}]*)\}", re.DOTALL)
_GO_TLS_CALL_RE = re.compile(r"\bListenAndServe(TLS)?\s*\(")
_GO_ECHO_CORS_DEFAULT_RE = re.compile(r"\bmiddleware\.CORS\s*\(\s*\)")
_GO_ECHO_CORS_CFG_RE = re.compile(r"\bmiddleware\.CORSWithConfig\s*\(([\s\S]*)\)")
_GO_GIN_CORS_DEFAULT_RE = re.compile(r"\bcors\.Default\s*\(\s*\)")
_GO_GIN_CORS_NEW_RE = re.compile(r"\bcors\.New\s*\(([\s\S]*)\)")
_GO_ALLOW_ALL_ORIGINS_RE = re.compile(r"\bAllowAllOrigins\s*:\s*true\b")
_GO_ALLOW_ORIGINS_FIELD_RE = re.compile(r"\bAllowOrigins\s*:\s*\[\]string\s*\{([^}]*)\}", re.DOTALL)
_GO_ALLOW_ORIGIN_FUNC_RE = re.compile(r"\bAllowOriginFunc\s*:")
_GO_ALLOW_CREDS_TRUE_RE = re.compile(r"\bAllowCredentials\s*:\s*true\b")
_GO_WILDCARD_STR_RE = re.compile(r'["`]\*["`]')

_JS_USE_CALL_RE = re.compile(r"\b(?:app|router)\s*\.\s*use\s*\(")
_JS_CORS_CALL_RE = re.compile(r"\bcors\s*\(")
_JS_WILDCARD_ORIGIN_RE = re.compile(
    r"""\borigin\s*:\s*(?:['"`]\*['"`]|\[[^\]]*['"`]\*['"`][^\]]*\])"""
)
_JS_CORS_CREDS_TRUE_RE = re.compile(r"\bcredentials\s*:\s*true\b")
_NEST_APP_GUARD_RE = re.compile(
    r"provide\s*:\s*APP_GUARD\s*,\s*(?:useClass|useExisting|useValue)\s*:\s*([A-Za-z_$][\w$]*)",
    re.DOTALL,
)
_NEST_GLOBAL_GUARD_RE = re.compile(r"useGlobalGuards\s*\(([^)]*)\)", re.DOTALL)
_NEST_VALIDATION_PIPE_RE = re.compile(
    r"useGlobalPipes\s*\(\s*new\s+ValidationPipe\s*\(([^)]*)\)", re.DOTALL
)
_NEST_PUBLIC_RE = re.compile(r"@Public\s*\(\s*\)")
_JS_ROUTE_PATH_RE = re.compile(
    r"@(?:Get|Post|Put|Delete|Patch|All)\s*\(\s*['\"]([^'\"]*)['\"]\s*\)"
)
_PROXY_ENTRY_RE = re.compile(
    r"['\"](/[^'\"]*)['\"]\s*:\s*(?:\{[^}]*target\s*:\s*['\"]([^'\"]+)['\"]|['\"]([^'\"]+)['\"])",
    re.DOTALL,
)

# Conflict-detection regexes
_UNAUTH_CLAIM_RE = re.compile(
    r"(?:\bunauthenticated\b|\bwithout\s+auth(?:entication)?\b|\bno\s+auth(?:entication)?\b|"
    r"\bpre-?auth\b|\banonymous\s+access\b|\bnot\s+authenticated\b|"
    r"无需登录|未授权|免登录|无需认证|匿名访问)",
    re.IGNORECASE,
)
_DEFAULT_DISABLED_ACK_RE = re.compile(
    r"(?:\bdisabled\s+by\s+default\b|\bdefault(?:s|\s+is)?\s+(?:to\s+)?disabled\b|"
    r"\brequires?\s+enabling\b|\boff\s+by\s+default\b|\bwhen\s+enabled\b|"
    r"默认关闭|默认禁用|需手动开启|开启后才)",
    re.IGNORECASE,
)
_CRED_CUE_RE = re.compile(
    r"(?:\bcredential|\bdefault\s+pass|\bhardcoded\s+pass|\bweak\s+pass|\bpassword\b|"
    r"\blogin\b|\baccount\b|\badmin\b|\bdruid\b|\bstatview|\bauth\b|"
    r"凭据|口令|密码|账号|默认|弱口令|登录)",
    re.IGNORECASE,
)
_CRED_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_.-]{2,32})\s*[:/]\s*([A-Za-z0-9_!@#$%^&*+=.-]{2,48})"
    r"(?![A-Za-z0-9_./-])"
)
_EXPLICIT_PWD_RE = re.compile(
    r"\b(?:login[-_]?password|password|passwd|pwd|cipher[-_]?key)\b['\"`]?"
    r"\s*(?:=|:|is)\s*['\"`]?([^\s'\"`,;)\]}]{2,64})['\"`]?",
    re.IGNORECASE,
)
_URL_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])(/[A-Za-z0-9_./*{}-]{1,120})")
_NON_CRED_SEGMENTS = frozenset(
    {
        "api",
        "v1",
        "v2",
        "v3",
        "http",
        "https",
        "index",
        "html",
        "json",
        "xml",
        "yml",
        "yaml",
        "java",
        "src",
        "main",
        "resources",
        "com",
        "org",
        "app",
        "backend",
        "frontend",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "true",
        "false",
        "null",
        "none",
        "utf",
        "application",
        "text",
        "content",
        "type",
        "druid",
        "login",
    }
)
_STATIC_EXT_RE = re.compile(r"\.(?:java|py|go|js|ts|jsx|tsx|vue|yml|yaml|xml|properties|json|md)$")
_PLACEHOLDER_CRED_RE = re.compile(
    r"^(?:\$\{.*\}|<.*>|\*+|\.{2,}|redacted|xxx+|placeholder|changeme|your_.*)$",
    re.IGNORECASE,
)


def _norm_key(key: str) -> str:
    return re.sub(r"[-_.]", "", key).lower()


def _is_secret_key(key: str) -> bool:
    leaf = key.rsplit(".", 1)[-1]
    return bool(_SECRET_KEY_RE.search(leaf))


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
    text, raw_bool = _scalar_to_str_and_bool(raw_value)
    is_placeholder = bool(_ENV_PLACEHOLDER_RE.match(text)) if text else False
    is_secret = (
        force_secret
        if force_secret is not None
        else (_is_secret_key(key) and not is_placeholder and raw_bool is None)
    )
    salt = secrets.token_hex(16)
    return ConfigFact(
        key=key,
        value_masked=_mask_value(text, is_secret=is_secret),
        value_hash=_digest_value(text, salt),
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
        return hmac.compare_digest(self.value_hash, _digest_value(candidate, self._salt))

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
        return {
            "file_path": self.file_path,
            "line_start": self.line_start,
            "kind": self.kind,
            "snippet": self.snippet[:_MAX_SNIPPET_CHARS],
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
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
            return None
        if resolved.stat().st_size > _MAX_FILE_BYTES:
            return None
        return resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _iter_repo_files(repo_root: Path) -> list[tuple[Path, str]]:
    root_resolved = repo_root.resolve()
    items: list[tuple[Path, str]] = []
    for current_dir, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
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
            if len(items) >= _MAX_SCAN_FILES:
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
    base = prefix.strip().rstrip("/")
    tail = suffix.strip().lstrip("/")
    if not base and not tail:
        return "/"
    if not base:
        return _normalize_path(tail)
    if not tail:
        return _normalize_path(base)
    return _normalize_path(f"{base}/{tail}")


def _ant_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    norm = _normalize_path(pattern)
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
    return bool(_ant_pattern_to_regex(pattern).match(_normalize_path(path)))


def _is_relevant_java_config_key(key: str) -> bool:
    norm = _norm_key(key)
    if _is_secret_key(key):
        return True
    if any(norm.endswith(sfx) for sfx in _JAVA_CONFIG_EXACT_SUFFIXES):
        return True
    if norm.endswith("enabled") and any(scope in norm for scope in _JAVA_CONFIG_SCOPES):
        return True
    return any(scope in norm for scope in ("statviewservlet", "webstatfilter"))


def _classify_flag_kind(flag_key: str) -> Literal["feature", "defense"]:
    norm = flag_key.lower()
    if any(tok in norm for tok in _DEFENSE_FLAG_TOKENS):
        return "defense"
    if any(tok in norm for tok in _FEATURE_FLAG_TOKENS):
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
        "kind": kind or _classify_flag_kind(key),
        "file_path": file_path,
        "line_start": line_start,
        "framework": framework,
    }
    if detail is not None:
        entry["detail"] = detail
    table.feature_flags[key] = entry


def _java_framework_for_key(key: str) -> str:
    norm = _norm_key(key)
    if "shiro" in norm:
        return "shiro"
    if "druid" in norm or "statviewservlet" in norm or "webstatfilter" in norm:
        return "druid"
    if "gen" in norm and "allowoverwrite" in norm:
        return "spring_boot"
    if "security" in norm:
        return "spring_security"
    return "spring_boot"


def _record_java_kv(
    table: FrameworkTruthTable,
    frameworks: set[str],
    key: str,
    value: Any,
    rel_path: str,
    line_start: int,
) -> None:
    if not _is_relevant_java_config_key(key):
        return
    fw = _java_framework_for_key(key)
    frameworks.add("spring_boot")
    if fw != "spring_boot":
        frameworks.add(fw)
    fact = _make_config_fact(
        key=key,
        raw_value=value,
        file_path=rel_path,
        line_start=line_start,
        framework=fw,
    )
    table.config_facts.append(fact)
    if fact.raw_bool is not None:
        norm = _norm_key(key)
        if "allowoverwrite" in norm:
            _record_feature_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="feature",
            )
        elif "captchaenabled" in norm:
            _record_feature_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="defense",
            )
        elif "csrf" in norm and norm.endswith("enabled"):
            _record_feature_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="defense",
            )
        elif "xss" in norm and norm.endswith("enabled"):
            _record_feature_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="defense",
            )
        elif "statviewservlet" in norm and norm.endswith("enabled"):
            _record_feature_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="feature",
            )
        elif "h2console" in norm and norm.endswith("enabled"):
            _record_feature_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="feature",
            )


def _flatten_yaml_node(
    node: yaml.Node | None,
    loader: yaml.SafeLoader,
    prefix: str = "",
) -> list[tuple[str, Any, int]]:
    out: list[tuple[str, Any, int]] = []
    if not isinstance(node, yaml.MappingNode):
        return out
    for key_node, val_node in node.value:
        if not isinstance(key_node, yaml.ScalarNode):
            continue
        key_str = str(key_node.value).strip()
        full_key = f"{prefix}.{key_str}" if prefix else key_str
        line_no = key_node.start_mark.line + 1
        if isinstance(val_node, yaml.MappingNode):
            out.extend(_flatten_yaml_node(val_node, loader, full_key))
        elif isinstance(val_node, yaml.ScalarNode):
            try:
                scalar_val = loader.construct_object(val_node, deep=True)
            except yaml.YAMLError:
                scalar_val = val_node.value
            out.append((full_key, scalar_val, line_no))
        elif isinstance(val_node, yaml.SequenceNode):
            items = [
                str(child.value) for child in val_node.value if isinstance(child, yaml.ScalarNode)
            ]
            out.append((full_key, ",".join(items), line_no))
    return out


def _fallback_yaml_parse(text: str) -> list[tuple[str, str, int]]:
    """Minimal indentation-aware fallback parser for malformed YAML files."""
    out: list[tuple[str, str, int]] = []
    stack: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        if ":" not in stripped:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        key_part, val_part = stripped.split(":", 1)
        key_part = key_part.strip().strip("\"'")
        if not key_part or key_part.startswith("-"):
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        val_clean = val_part.strip()
        if not val_clean or val_clean.startswith("#"):
            stack.append((indent, key_part))
            continue
        # Strip inline comment only when unquoted.
        if val_clean[0] in ("'", '"') and len(val_clean) >= 2:
            quote = val_clean[0]
            end_q = val_clean.find(quote, 1)
            val_clean = val_clean[1:end_q] if end_q > 0 else val_clean.strip(quote)
        else:
            val_clean = re.split(r"\s+#", val_clean, maxsplit=1)[0].strip()
        full_key = ".".join([*(part for _, part in stack), key_part])
        out.append((full_key, val_clean, line_no))
    return out


def _parse_yaml_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    entries: list[tuple[str, Any, int]] = []
    try:
        # Compose nodes directly to preserve exact source line numbers per key.
        loader = yaml.SafeLoader(text)
        try:
            while loader.check_node():
                node = loader.get_node()
                entries.extend(_flatten_yaml_node(node, loader))
        finally:
            loader.dispose()
    except yaml.YAMLError:
        table.notes.append(f"Malformed YAML parsed via fallback line parser: {rel_path}")
        entries = _fallback_yaml_parse(text)

    for key, val, line_no in entries:
        _record_java_kv(table, frameworks, key, val, rel_path, line_no)


def _parse_properties_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        match = re.match(r"^([^=:\s]+)\s*[=:]\s*(.*)$", line)
        if not match:
            continue
        key, val = match.group(1).strip(), match.group(2).strip()
        _record_java_kv(table, frameworks, key, val, rel_path, line_no)


def _shiro_expr_requires_auth(expr: str) -> bool:
    tokens = [tok.strip().split("[", 1)[0].lower() for tok in expr.split(",") if tok.strip()]
    if not tokens:
        return False
    if any(tok in _SHIRO_AUTH_TOKENS for tok in tokens):
        return True
    return "anon" not in tokens


def _extract_quoted_paths(arg_str: str) -> list[str]:
    return [m.group(1).strip() for m in _JAVA_QUOTED_STR_RE.finditer(arg_str) if m.group(1).strip()]


def _parse_java_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    cleaned = _strip_c_comments(text)

    # Shiro filterChainDefinitionMap / addPathDefinition
    if "filterChainDefinitionMap" in cleaned or "ShiroFilterFactoryBean" in cleaned:
        frameworks.add("shiro")
        for match in _JAVA_MAP_PUT_RE.finditer(cleaned):
            pattern, expr = match.group(1).strip(), match.group(2).strip()
            if not pattern.startswith("/"):
                continue
            auth_req = _shiro_expr_requires_auth(expr)
            line_no = _line_of_offset(cleaned, match.start())
            table.filter_rules.append(
                FilterRule(
                    pattern=pattern,
                    expression=expr,
                    auth_required=auth_req,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="shiro",
                )
            )
            if not auth_req:
                table.anonymous_paths.append(pattern)

    # Spring Security SecurityFilterChain
    if (
        "SecurityFilterChain" in cleaned
        or "authorizeHttpRequests" in cleaned
        or "authorizeRequests" in cleaned
    ):
        frameworks.add("spring_security")
        for match in _SPRING_MATCHER_RE.finditer(cleaned):
            paths = _extract_quoted_paths(match.group(1))
            action = match.group(2)
            auth_req = action != "permitAll"
            line_no = _line_of_offset(cleaned, match.start())
            for p in paths:
                if not p.startswith("/"):
                    continue
                table.filter_rules.append(
                    FilterRule(
                        pattern=p,
                        expression=f"{action}()",
                        auth_required=auth_req,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="spring_security",
                    )
                )
                if not auth_req:
                    table.anonymous_paths.append(p)
        for match in _SPRING_ANY_REQ_RE.finditer(cleaned):
            action = match.group(1)
            auth_req = action != "permitAll"
            table.filter_rules.append(
                FilterRule(
                    pattern="/**",
                    expression=f"anyRequest().{action}()",
                    auth_required=auth_req,
                    file_path=rel_path,
                    line_start=_line_of_offset(cleaned, match.start()),
                    framework="spring_security",
                )
            )
        for match in _SPRING_CSRF_DISABLE_RE.finditer(cleaned):
            line_no = _line_of_offset(cleaned, match.start())
            table.config_facts.append(
                _make_config_fact(
                    key="spring_security.csrf.enabled",
                    raw_value=False,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="spring_security",
                )
            )
            _record_feature_flag(
                table,
                "spring_security.csrf.enabled",
                False,
                file_path=rel_path,
                line_start=line_no,
                framework="spring_security",
                kind="defense",
            )

    # Druid StatViewServlet bean registration
    if "StatViewServlet" in cleaned:
        frameworks.add("druid")
        for match in _SERVLET_REG_RE.finditer(cleaned):
            table.notes.append(
                f"Druid StatViewServlet registered at {match.group(1)} ({rel_path}:{_line_of_offset(cleaned, match.start())})"
            )
        for match in _JAVA_MAP_PUT_RE.finditer(cleaned):
            param_key, param_val = match.group(1).strip(), match.group(2).strip()
            if _norm_key(param_key) in (
                "loginusername",
                "loginpassword",
                "allow",
                "deny",
                "resetenable",
            ):
                table.config_facts.append(
                    _make_config_fact(
                        key=f"druid.statViewServlet.{param_key}",
                        raw_value=param_val,
                        file_path=rel_path,
                        line_start=_line_of_offset(cleaned, match.start()),
                        framework="druid",
                    )
                )

    # @Anonymous / @AnonymousAccess / @PermitAll controller endpoints
    if _JAVA_ANON_RE.search(cleaned):
        class_match = re.search(r"\bclass\s+\w+", cleaned)
        class_header = cleaned[: class_match.start()] if class_match else ""
        class_anon = bool(_JAVA_ANON_RE.search(class_header))
        class_prefixes: list[str] = [""]
        cm_match = _JAVA_CLASS_MAPPING_RE.search(class_header)
        if cm_match:
            found_prefixes = _extract_quoted_paths(cm_match.group(1))
            if found_prefixes:
                class_prefixes = found_prefixes

        for match in _JAVA_METHOD_ANNOT_RE.finditer(cleaned):
            annots = match.group(1)
            method_anon = bool(_JAVA_ANON_RE.search(annots))
            if not (class_anon or method_anon):
                continue
            line_no = _line_of_offset(cleaned, match.start())
            for map_match in _JAVA_MAPPING_VALUE_RE.finditer(annots):
                raw_args = map_match.group(1) or ""
                method_paths = _extract_quoted_paths(raw_args) or [""]
                for prefix in class_prefixes:
                    for mp in method_paths:
                        full = _join_route_paths(prefix, mp)
                        table.anonymous_paths.append(full)
                        table.filter_rules.append(
                            FilterRule(
                                pattern=full,
                                expression="@Anonymous",
                                auth_required=False,
                                file_path=rel_path,
                                line_start=line_no,
                                framework="shiro" if "shiro" in frameworks else "spring_boot",
                            )
                        )


def _parse_mybatis_xml(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    if "<mapper" not in text and "mybatis.org" not in text:
        return
    frameworks.add("mybatis")
    cleaned = _strip_xml_comments(text)
    for line_no, line in enumerate(cleaned.splitlines(), 1):
        has_interp = bool(_MYBATIS_INTERP_RE.search(line))
        has_param = bool(_MYBATIS_PARAM_RE.search(line))
        if has_interp:
            table.sql_binding_sites.append(
                SqlBindingSite(
                    file_path=rel_path,
                    line_start=line_no,
                    kind="interpolated",
                    snippet=line.strip()[:_MAX_SNIPPET_CHARS],
                )
            )
        if has_param:
            table.sql_binding_sites.append(
                SqlBindingSite(
                    file_path=rel_path,
                    line_start=line_no,
                    kind="parameterized",
                    snippet=line.strip()[:_MAX_SNIPPET_CHARS],
                )
            )


def _ast_literal_or_name(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_ast_literal_or_name(el) for el in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values, strict=False):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                out[k.value] = _ast_literal_or_name(v)
        return out
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return ast.unparse(node)
    return None


def _parse_python_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return

    file_name = Path(rel_path).name
    is_settings = "settings" in file_name.lower()
    imports_fastapi = "fastapi" in text
    imports_flask = "flask" in text
    imports_jinja = "jinja2" in text or "Jinja2Templates" in text

    if is_settings and any(
        k in text for k in ("INSTALLED_APPS", "MIDDLEWARE", "ROOT_URLCONF", "REST_FRAMEWORK")
    ):
        frameworks.add("django")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if not isinstance(target, ast.Name):
                    continue
                name = target.id
                val = _ast_literal_or_name(node.value)
                line_no = node.lineno
                if name in (
                    "DEBUG",
                    "CSRF_COOKIE_SECURE",
                    "CSRF_COOKIE_HTTPONLY",
                    "SESSION_COOKIE_SECURE",
                    "SESSION_COOKIE_HTTPONLY",
                    "SECRET_KEY",
                    "USE_X_FORWARDED_HOST",
                ):
                    fact_val = val if val is not None else ast.unparse(node.value)
                    fact = _make_config_fact(
                        key=f"django.{name}",
                        raw_value=fact_val,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="django",
                    )
                    table.config_facts.append(fact)
                    if name == "DEBUG" and isinstance(val, bool):
                        _record_feature_flag(
                            table,
                            "django.debug",
                            val,
                            file_path=rel_path,
                            line_start=line_no,
                            framework="django",
                            kind="feature",
                        )
                elif name == "MIDDLEWARE" and isinstance(val, list):
                    mw_strs = [s for s in val if isinstance(s, str)]
                    has_csrf = any("CsrfViewMiddleware" in s for s in mw_strs)
                    _record_feature_flag(
                        table,
                        "django.csrf_middleware",
                        has_csrf,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="django",
                        kind="defense",
                    )
                    for mw in mw_strs:
                        if "CsrfViewMiddleware" in mw or "SecurityMiddleware" in mw:
                            table.filter_rules.append(
                                FilterRule(
                                    pattern="/**",
                                    expression=mw,
                                    auth_required=False,
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                )
                            )
                        elif "LoginRequiredMiddleware" in mw:
                            table.filter_rules.append(
                                FilterRule(
                                    pattern="/**",
                                    expression=mw,
                                    auth_required=True,
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                )
                            )
                elif name == "REST_FRAMEWORK" and isinstance(val, dict):
                    perms = val.get("DEFAULT_PERMISSION_CLASSES")
                    if isinstance(perms, list):
                        perm_strs = [p for p in perms if isinstance(p, str)]
                        for p in perm_strs:
                            auth_req = "AllowAny" not in p
                            table.filter_rules.append(
                                FilterRule(
                                    pattern="/**",
                                    expression=p,
                                    auth_required=auth_req,
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                )
                            )
                elif name == "TEMPLATES" and isinstance(val, list):
                    for tpl in val:
                        if isinstance(tpl, dict):
                            opts = tpl.get("OPTIONS")
                            if isinstance(opts, dict) and isinstance(opts.get("autoescape"), bool):
                                _record_feature_flag(
                                    table,
                                    "jinja2.autoescape",
                                    opts["autoescape"],
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                    kind="defense",
                                )

    if not (imports_fastapi or imports_flask or imports_jinja):
        return

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if imports_fastapi and func_name == "FastAPI":
                frameworks.add("fastapi")
                for kw in node.keywords:
                    if kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        for elt in kw.value.elts:
                            if (
                                isinstance(elt, ast.Call)
                                and isinstance(elt.func, ast.Name)
                                and elt.func.id == "Depends"
                                and elt.args
                            ):
                                dep_expr = ast.unparse(elt.args[0])
                                table.filter_rules.append(
                                    FilterRule(
                                        pattern="/**",
                                        expression=f"Depends({dep_expr})",
                                        auth_required=bool(_AUTH_MW_RE.search(dep_expr)),
                                        file_path=rel_path,
                                        line_start=elt.lineno,
                                        framework="fastapi",
                                    )
                                )
            elif imports_fastapi and func_name == "add_middleware" and node.args:
                mw_name = ast.unparse(node.args[0])
                frameworks.add("fastapi")
                kw_map = {kw.arg: _ast_literal_or_name(kw.value) for kw in node.keywords if kw.arg}
                table.filter_rules.append(
                    FilterRule(
                        pattern="/**",
                        expression=mw_name,
                        auth_required=bool(_AUTH_MW_RE.search(mw_name)),
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="fastapi",
                    )
                )
                if "CORSMiddleware" in mw_name:
                    origins = kw_map.get("allow_origins")
                    creds = kw_map.get("allow_credentials")
                    if origins is not None:
                        table.config_facts.append(
                            _make_config_fact(
                                key="fastapi.cors.allow_origins",
                                raw_value=json.dumps(origins)
                                if isinstance(origins, list)
                                else origins,
                                file_path=rel_path,
                                line_start=node.lineno,
                                framework="fastapi",
                            )
                        )
                    if isinstance(creds, bool):
                        table.config_facts.append(
                            _make_config_fact(
                                key="fastapi.cors.allow_credentials",
                                raw_value=creds,
                                file_path=rel_path,
                                line_start=node.lineno,
                                framework="fastapi",
                            )
                        )
                    _record_feature_flag(
                        table,
                        "fastapi.cors",
                        True,
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="fastapi",
                        kind="defense",
                    )
            elif imports_flask and func_name == "Flask":
                frameworks.add("flask")
            elif imports_flask and func_name in ("CSRFProtect", "CORS", "LoginManager"):
                frameworks.add("flask")
                table.filter_rules.append(
                    FilterRule(
                        pattern="/**",
                        expression=func_name,
                        auth_required=func_name == "LoginManager",
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="flask",
                    )
                )
            elif imports_jinja and func_name == "Environment":
                frameworks.add("jinja2")
                autoescape_val: bool | None = None
                for kw in node.keywords:
                    if kw.arg == "autoescape":
                        raw = _ast_literal_or_name(kw.value)
                        autoescape_val = raw if isinstance(raw, bool) else bool(raw)
                effective = False if autoescape_val is None else autoescape_val
                table.config_facts.append(
                    _make_config_fact(
                        key="jinja2.autoescape",
                        raw_value=effective,
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="jinja2",
                    )
                )
                _record_feature_flag(
                    table,
                    "jinja2.autoescape",
                    effective,
                    file_path=rel_path,
                    line_start=node.lineno,
                    framework="jinja2",
                    kind="defense",
                )
        elif imports_flask and isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Attribute)
                    and target.value.attr == "config"
                    and isinstance(target.slice, ast.Constant)
                    and isinstance(target.slice.value, str)
                ):
                    frameworks.add("flask")
                    cfg_key = target.slice.value
                    val = _ast_literal_or_name(node.value)
                    fact_val = val if val is not None else ast.unparse(node.value)
                    table.config_facts.append(
                        _make_config_fact(
                            key=f"flask.{cfg_key}",
                            raw_value=fact_val,
                            file_path=rel_path,
                            line_start=node.lineno,
                            framework="flask",
                        )
                    )
                    if cfg_key == "DEBUG" and isinstance(val, bool):
                        _record_feature_flag(
                            table,
                            "flask.debug",
                            val,
                            file_path=rel_path,
                            line_start=node.lineno,
                            framework="flask",
                            kind="feature",
                        )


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
    table.config_facts.append(
        _make_config_fact(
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
            _make_config_fact(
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
    _record_feature_flag(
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


def _parse_go_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    cleaned = _strip_c_comments(text)
    fw: str | None = None
    if (
        "github.com/gin-gonic/gin" in cleaned
        or "github.com/gin-contrib/cors" in cleaned
        or "gin.Default(" in cleaned
        or "gin.New(" in cleaned
    ):
        fw = "gin"
        frameworks.add("gin")
    elif "github.com/labstack/echo" in cleaned or "echo.New(" in cleaned:
        fw = "echo"
        frameworks.add("echo")
    elif '"net/http"' in cleaned:
        fw = "net/http"
        frameworks.add("net/http")

    if fw is not None:
        root_vars = set(
            re.findall(r"\b(\w+)\s*:?=\s*(?:gin\.(?:New|Default)|echo\.New)\s*\(", cleaned)
        )
        root_vars.update(re.findall(r"\b(\w+)\s+\*(?:gin\.Engine|echo\.Echo)\b", cleaned))
        group_params = set(
            re.findall(r"\b(\w+)\s+\*(?:gin\.RouterGroup|echo\.Group)\b", cleaned)
        )
        group_decls = re.findall(
            r'\b(\w+)\s*:?=\s*(\w+)\.Group\s*\(\s*"([^"]*)"', cleaned
        )
        group_prefixes: dict[str, str] = {}
        for _ in range(4):
            changed = False
            for var, parent, seg in group_decls:
                base = group_prefixes.get(parent, "")
                joined = f"{base.rstrip('/')}/{seg.lstrip('/')}" if base else seg
                norm = _normalize_path(joined) if joined else "/"
                if group_prefixes.get(var) != norm:
                    group_prefixes[var] = norm
                    changed = True
            if not changed:
                break

        for offset, raw_args in _iter_balanced_call_args(cleaned, _GO_USE_CALL_RE):
            dot_idx = cleaned.find(".", offset)
            recv = cleaned[offset:dot_idx].strip() if dot_idx > offset else ""
            pattern: str | None = "/**"
            if recv in group_prefixes:
                pfx = group_prefixes[recv]
                pattern = f"{pfx.rstrip('/')}/**" if pfx != "/" else "/**"
            elif recv in group_params or (root_vars and recv not in root_vars):
                pattern = None

            search_pos = cleaned.find("(", offset)
            if search_pos >= 0:
                search_pos += 1
            else:
                search_pos = offset
            for mw in _split_top_level_args(raw_args):
                mw_pos = cleaned.find(mw, search_pos)
                if mw_pos >= 0:
                    line_no = _line_of_offset(cleaned, mw_pos)
                    search_pos = mw_pos + len(mw)
                else:
                    line_no = _line_of_offset(cleaned, offset)
                if pattern is not None:
                    table.filter_rules.append(
                        FilterRule(
                            pattern=pattern,
                            expression=mw,
                            auth_required=bool(_AUTH_MW_RE.search(mw)),
                            file_path=rel_path,
                            line_start=line_no,
                            framework=fw,
                        )
                    )
                if fw == "echo":
                    if _GO_ECHO_CORS_DEFAULT_RE.search(mw):
                        _record_permissive_cors(
                            table,
                            framework="echo",
                            rel_path=rel_path,
                            line_no=line_no,
                            allow_credentials=False,
                            detail="middleware.CORS() uses default wildcard AllowOrigins=['*']",
                            note=(
                                "Permissive default Echo CORS (middleware.CORS()) allows "
                                f"wildcard origin in {rel_path}:{line_no}"
                            ),
                        )
                    elif cfg_m := _GO_ECHO_CORS_CFG_RE.search(mw):
                        cfg_body = cfg_m.group(1)
                        origins_m = _GO_ALLOW_ORIGINS_FIELD_RE.search(cfg_body)
                        has_wildcard = (
                            origins_m is not None
                            and bool(_GO_WILDCARD_STR_RE.search(origins_m.group(1)))
                        ) or (
                            origins_m is None and _GO_ALLOW_ORIGIN_FUNC_RE.search(cfg_body) is None
                        )
                        if has_wildcard:
                            creds = bool(_GO_ALLOW_CREDS_TRUE_RE.search(cfg_body))
                            _record_permissive_cors(
                                table,
                                framework="echo",
                                rel_path=rel_path,
                                line_no=line_no,
                                allow_credentials=creds,
                                detail=(
                                    "middleware.CORSWithConfig allows wildcard origin with "
                                    "credentials"
                                    if creds
                                    else "middleware.CORSWithConfig allows wildcard origin"
                                ),
                                note=(
                                    "Permissive Echo CORS allows wildcard origin"
                                    + (" with credentials" if creds else "")
                                    + f" in {rel_path}:{line_no}"
                                ),
                            )
                elif fw == "gin":
                    if _GO_GIN_CORS_DEFAULT_RE.search(mw):
                        _record_permissive_cors(
                            table,
                            framework="gin",
                            rel_path=rel_path,
                            line_no=line_no,
                            allow_credentials=False,
                            detail="cors.Default() enables AllowAllOrigins=true",
                            note=(
                                "Permissive default Gin CORS (cors.Default()) allows all "
                                f"origins in {rel_path}:{line_no}"
                            ),
                        )
                    elif cfg_m := _GO_GIN_CORS_NEW_RE.search(mw):
                        cfg_body = cfg_m.group(1)
                        origins_m = _GO_ALLOW_ORIGINS_FIELD_RE.search(cfg_body)
                        has_wildcard = bool(_GO_ALLOW_ALL_ORIGINS_RE.search(cfg_body)) or (
                            origins_m is not None
                            and bool(_GO_WILDCARD_STR_RE.search(origins_m.group(1)))
                        )
                        if has_wildcard:
                            creds = bool(_GO_ALLOW_CREDS_TRUE_RE.search(cfg_body))
                            _record_permissive_cors(
                                table,
                                framework="gin",
                                rel_path=rel_path,
                                line_no=line_no,
                                allow_credentials=creds,
                                detail=(
                                    "cors.New allows wildcard origin with credentials"
                                    if creds
                                    else "cors.New allows wildcard origin"
                                ),
                                note=(
                                    "Permissive Gin CORS allows wildcard origin"
                                    + (" with credentials" if creds else "")
                                    + f" in {rel_path}:{line_no}"
                                ),
                            )

    for match in _GO_TEMPLATE_IMPORT_RE.finditer(cleaned):
        pkg = match.group(1)
        line_no = _line_of_offset(cleaned, match.start())
        is_html = pkg == "html/template"
        flag_key = "go.html_template" if is_html else "go.text_template"
        _record_feature_flag(
            table,
            flag_key,
            True,
            file_path=rel_path,
            line_start=line_no,
            framework=fw or "go",
            kind="defense" if is_html else "feature",
        )
        table.config_facts.append(
            _make_config_fact(
                key=flag_key,
                raw_value=True,
                file_path=rel_path,
                line_start=line_no,
                framework=fw or "go",
            )
        )

    for match in _GO_SERVER_BLOCK_RE.finditer(cleaned):
        body = match.group(1)
        line_no = _line_of_offset(cleaned, match.start())
        has_read = "ReadTimeout" in body or "ReadHeaderTimeout" in body
        has_write = "WriteTimeout" in body
        has_tls = "TLSConfig" in body
        table.config_facts.append(
            _make_config_fact(
                key="go.http.server.timeouts_configured",
                raw_value=has_read and has_write,
                file_path=rel_path,
                line_start=line_no,
                framework="net/http",
            )
        )
        if has_tls:
            table.config_facts.append(
                _make_config_fact(
                    key="go.http.server.tls_configured",
                    raw_value=True,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="net/http",
                )
            )

    for match in _GO_TLS_CALL_RE.finditer(cleaned):
        uses_tls = bool(match.group(1))
        table.config_facts.append(
            _make_config_fact(
                key="go.http.server.listen_tls",
                raw_value=uses_tls,
                file_path=rel_path,
                line_start=_line_of_offset(cleaned, match.start()),
                framework="net/http",
            )
        )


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


def _parse_js_ts_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    name = Path(rel_path).name.lower()
    cleaned = _strip_c_comments(text)

    if name.startswith(("vite.config.", "webpack.config.")):
        for match in _PROXY_ENTRY_RE.finditer(cleaned):
            prefix = match.group(1)
            target = match.group(2) or match.group(3)
            table.config_facts.append(
                _make_config_fact(
                    key=f"proxy.{prefix}",
                    raw_value=target,
                    file_path=rel_path,
                    line_start=_line_of_offset(cleaned, match.start()),
                    framework="vite" if name.startswith("vite.") else "webpack",
                )
            )
        return

    is_express = "express" in cleaned and (
        "app.use" in cleaned or "router.use" in cleaned or "express()" in cleaned
    )
    is_nest = (
        "@nestjs/" in cleaned
        or "APP_GUARD" in cleaned
        or "useGlobalGuards" in cleaned
        or "useGlobalPipes" in cleaned
    )

    if is_express:
        frameworks.add("express")
        express_apps = set(
            re.findall(
                r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\s*\(\s*\)", cleaned
            )
        )
        express_routers = set(
            re.findall(
                r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express\s*\.\s*)?Router\s*\(",
                cleaned,
            )
        )
        has_router_ctor = bool(re.search(r"\b(?:express\s*\.\s*)?Router\s*\(", cleaned))
        for offset, arg_str in _iter_balanced_call_args(cleaned, _JS_USE_CALL_RE):
            dot_idx = cleaned.find(".", offset)
            recv = cleaned[offset:dot_idx].strip() if dot_idx > offset else ""
            is_subrouter = recv in express_routers or (
                recv == "router" and has_router_ctor and recv not in express_apps
            )
            line_no = _line_of_offset(cleaned, offset)
            pattern = "/**"
            expr = arg_str
            path_m = re.match(r"^['\"](/[^'\"]*)['\"]\s*,\s*(.+)$", arg_str, re.DOTALL)
            if path_m:
                pattern = path_m.group(1)
                expr = path_m.group(2).strip()
            short_expr = re.sub(r"\s+", " ", expr)[:120]
            auth_req = bool(_AUTH_MW_RE.search(short_expr))
            if not (is_subrouter and pattern == "/**"):
                table.filter_rules.append(
                    FilterRule(
                        pattern=pattern,
                        expression=short_expr,
                        auth_required=auth_req,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="express",
                    )
                )
            lower_expr = short_expr.lower()
            for token, flag_name in (
                ("helmet", "express.helmet"),
                ("csurf", "express.csurf"),
                ("cors", "express.cors"),
            ):
                if token in lower_expr and pattern == "/**":
                    _record_feature_flag(
                        table,
                        flag_name,
                        True,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="express",
                        kind="defense",
                    )
            if "cors" in lower_expr:
                expr_pos = cleaned.find(expr, offset) if expr else offset
                for cors_off, cors_args in _iter_balanced_call_args(expr, _JS_CORS_CALL_RE):
                    cors_line = (
                        _line_of_offset(cleaned, expr_pos + cors_off) if expr_pos >= 0 else line_no
                    )
                    has_wildcard = bool(_JS_WILDCARD_ORIGIN_RE.search(cors_args))
                    creds = bool(_JS_CORS_CREDS_TRUE_RE.search(cors_args))
                    if has_wildcard and creds:
                        _record_permissive_cors(
                            table,
                            framework="express",
                            rel_path=rel_path,
                            line_no=cors_line,
                            allow_credentials=True,
                            detail=(
                                "cors({ origin: '*', credentials: true }) allows "
                                "credentialed cross-origin access"
                            ),
                            note=(
                                "Permissive Express CORS with wildcard origin and "
                                f"credentials in {rel_path}:{cors_line}"
                            ),
                        )
                    elif has_wildcard:
                        table.config_facts.append(
                            _make_config_fact(
                                key="express.cors.allow_origins",
                                raw_value="*",
                                file_path=rel_path,
                                line_start=cors_line,
                                framework="express",
                                force_secret=False,
                            )
                        )

    if is_nest:
        frameworks.add("nestjs")
        for match in _NEST_APP_GUARD_RE.finditer(cleaned):
            guard = match.group(1)
            line_no = _line_of_offset(cleaned, match.start())
            table.filter_rules.append(
                FilterRule(
                    pattern="/**",
                    expression=f"APP_GUARD:{guard}",
                    auth_required=True,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="nestjs",
                )
            )
            _record_feature_flag(
                table,
                "nestjs.app_guard",
                True,
                file_path=rel_path,
                line_start=line_no,
                framework="nestjs",
                kind="defense",
                detail=guard,
            )
        for match in _NEST_GLOBAL_GUARD_RE.finditer(cleaned):
            guards = re.sub(r"\s+", " ", match.group(1).strip())[:120]
            if guards:
                line_no = _line_of_offset(cleaned, match.start())
                table.filter_rules.append(
                    FilterRule(
                        pattern="/**",
                        expression=f"useGlobalGuards({guards})",
                        auth_required=True,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="nestjs",
                    )
                )
        for match in _NEST_VALIDATION_PIPE_RE.finditer(cleaned):
            opts = match.group(1)
            line_no = _line_of_offset(cleaned, match.start())
            wl_m = re.search(r"whitelist\s*:\s*(true|false)", opts)
            detail = f"whitelist={wl_m.group(1)}" if wl_m else None
            _record_feature_flag(
                table,
                "nestjs.validation_pipe",
                True,
                file_path=rel_path,
                line_start=line_no,
                framework="nestjs",
                kind="defense",
                detail=detail,
            )
            if wl_m:
                table.config_facts.append(
                    _make_config_fact(
                        key="nestjs.validation_pipe.whitelist",
                        raw_value=(wl_m.group(1) == "true"),
                        file_path=rel_path,
                        line_start=line_no,
                        framework="nestjs",
                    )
                )
        if _NEST_PUBLIC_RE.search(cleaned):
            ctrl_m = re.search(r"@Controller\s*\(\s*['\"]([^'\"]*)['\"]\s*\)", cleaned)
            ctrl_prefix = ctrl_m.group(1) if ctrl_m else ""
            for pub_m in _NEST_PUBLIC_RE.finditer(cleaned):
                window = cleaned[pub_m.end() : pub_m.end() + 200]
                route_m = _JS_ROUTE_PATH_RE.search(window)
                if route_m:
                    table.anonymous_paths.append(_join_route_paths(ctrl_prefix, route_m.group(1)))

    suffix = Path(rel_path).suffix.lower()
    if suffix in (".jsx", ".tsx"):
        frameworks.add("react")
    elif suffix == ".vue":
        frameworks.add("vue")


def _parse_package_json(text: str, frameworks: set[str]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    deps: dict[str, Any] = {}
    for section in ("dependencies", "devDependencies"):
        sec = data.get(section)
        if isinstance(sec, dict):
            deps.update(sec)
    for pkg, fw in (
        ("express", "express"),
        ("@nestjs/core", "nestjs"),
        ("react", "react"),
        ("vue", "vue"),
    ):
        if pkg in deps:
            frameworks.add(fw)


def _cap_sql_sites(sites: list[SqlBindingSite]) -> list[SqlBindingSite]:
    interp = [s for s in sites if s.kind == "interpolated"]
    param = [s for s in sites if s.kind == "parameterized"]
    # Keep interpolated ${} sites prioritized so parameterized #{} cannot crowd them out.
    kept = interp[:_MAX_SQL_SITES]
    remaining = _MAX_SQL_SITES - len(kept)
    if remaining > 0:
        kept.extend(param[:remaining])
    return sorted(kept, key=lambda s: (s.file_path, s.line_start, s.kind))


def extract_framework_truth(repo_root: Path) -> FrameworkTruthTable:
    """Extract a deterministic, secret-redacted FrameworkTruthTable from ``repo_root``."""
    table = FrameworkTruthTable()
    if not isinstance(repo_root, Path):
        repo_root = Path(repo_root)
    if not repo_root.exists() or not repo_root.is_dir():
        return table

    root_resolved = repo_root.resolve()
    frameworks: set[str] = set()

    for full_path, rel_path in _iter_repo_files(repo_root):
        name_lower = full_path.name.lower()
        suffix = full_path.suffix.lower()
        if suffix == ".vue":
            frameworks.add("vue")
            continue
        if suffix not in (
            ".yml",
            ".yaml",
            ".properties",
            ".java",
            ".xml",
            ".py",
            ".go",
            ".js",
            ".ts",
            ".mjs",
            ".cjs",
            ".jsx",
            ".tsx",
            ".json",
        ):
            continue
        if suffix == ".json" and name_lower != "package.json":
            continue
        text = _read_text_safe(full_path, root_resolved)
        if text is None:
            continue

        if suffix in (".yml", ".yaml"):
            if (
                name_lower.startswith(("application", "bootstrap", "generator"))
                or "/resources/" in rel_path
                or rel_path.startswith("resources/")
            ):
                _parse_yaml_file(text, rel_path, table, frameworks)
        elif suffix == ".properties":
            if (
                name_lower.startswith(("application", "bootstrap", "generator"))
                or "/resources/" in rel_path
                or rel_path.startswith("resources/")
            ):
                _parse_properties_file(text, rel_path, table, frameworks)
        elif suffix == ".java":
            _parse_java_file(text, rel_path, table, frameworks)
        elif suffix == ".xml":
            _parse_mybatis_xml(text, rel_path, table, frameworks)
        elif suffix == ".py":
            _parse_python_file(text, rel_path, table, frameworks)
        elif suffix == ".go":
            _parse_go_file(text, rel_path, table, frameworks)
        elif suffix == ".json" and name_lower == "package.json":
            _parse_package_json(text, frameworks)
        elif suffix in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
            _parse_js_ts_file(text, rel_path, table, frameworks)

    table.frameworks = sorted(frameworks)
    table.anonymous_paths = sorted({_normalize_path(p) for p in table.anonymous_paths if p})
    table.sql_binding_sites = _cap_sql_sites(table.sql_binding_sites)
    table.config_facts.sort(key=lambda f: (f.file_path, f.line_start, f.key))
    table.filter_rules.sort(key=lambda r: (r.file_path, r.line_start, r.pattern, r.expression))
    table.notes = sorted(set(table.notes))
    return table


def _get_field(finding: Any, name: str, default: Any = None) -> Any:
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _extract_finding_claim_text(finding: Any) -> str:
    """Concatenate claim fields only (excluding remediation_guide/fix_diff)."""
    parts: list[str] = []
    for field_name in (
        "title",
        "vulnerability_type",
        "summary",
        "expected_observation",
        "poc_script",
    ):
        val = _get_field(finding, field_name)
        if isinstance(val, str) and val.strip():
            parts.append(val)
    preconds = _get_field(finding, "attack_preconditions")
    if isinstance(preconds, str) and preconds.strip():
        parts.append(preconds)
    elif isinstance(preconds, list):
        parts.extend(str(item) for item in preconds if item)
    steps = _get_field(finding, "reproduction_steps")
    if isinstance(steps, list):
        parts.extend(str(step) for step in steps if step)
    chain = _get_field(finding, "evidence_chain")
    if isinstance(chain, list):
        for step in chain:
            for attr in ("explanation", "code_snippet"):
                val = _get_field(step, attr)
                if isinstance(val, str) and val.strip():
                    parts.append(val)
    return "\n".join(parts)


def _scope_of_cred_key(key: str) -> tuple[str, str | None]:
    norm = key.lower()
    for suffix, role in (
        ("loginusername", "user"),
        ("login_username", "user"),
        ("login-username", "user"),
        ("username", "user"),
        ("loginpassword", "pass"),
        ("login_password", "pass"),
        ("login-password", "pass"),
        ("password", "pass"),
        ("passwd", "pass"),
    ):
        if norm.endswith(suffix):
            scope = key[: len(key) - len(suffix)].rstrip("._-")
            return scope, role
    return key, None


def _norm_repo_rel_path(raw: str) -> str:
    norm = raw.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _unique_config_basenames(table: FrameworkTruthTable) -> frozenset[str]:
    files_by_name: dict[str, set[str]] = {}
    for fact in table.config_facts:
        norm = _norm_repo_rel_path(fact.file_path)
        if not norm:
            continue
        files_by_name.setdefault(Path(norm).name, set()).add(norm)
    return frozenset(name for name, paths in files_by_name.items() if len(paths) == 1)


def _is_scope_relevant(
    scope: str,
    file_path: str,
    finding_file: str,
    claim_lower: str,
    unique_basenames: frozenset[str] = frozenset(),
) -> bool:
    norm_finding = _norm_repo_rel_path(finding_file)
    norm_file = _norm_repo_rel_path(file_path)
    if norm_finding and norm_file:
        basename = Path(norm_file).name
        if norm_finding == norm_file or (
            basename in unique_basenames
            and (norm_finding == basename or norm_finding.endswith(f"/{basename}"))
        ):
            return True
    tokens = [tok for tok in re.split(r"[._-]+", scope.lower()) if len(tok) >= 4]
    generic = {"spring", "datasource", "server", "config", "default", "auth", "user", "login"}
    specific = [t for t in tokens if t not in generic]
    if not specific:
        if "datasource" in tokens:
            return any(kw in claim_lower for kw in ("datasource", "jdbc", "database"))
        return False
    return any(tok in claim_lower for tok in specific)


def _check_credential_conflicts(
    claim_text: str,
    claim_lower: str,
    finding_file: str,
    table: FrameworkTruthTable,
) -> list[TruthConflict]:
    conflicts: list[TruthConflict] = []
    if not claim_text:
        return conflicts

    # Group username/password pairs by (file_path, scope).
    pairs: dict[tuple[str, str], dict[str, ConfigFact]] = {}
    for fact in table.config_facts:
        scope, role = _scope_of_cred_key(fact.key)
        if role is not None:
            pairs.setdefault((fact.file_path, scope), {})[role] = fact

    has_cred_cue = bool(_CRED_CUE_RE.search(claim_text))
    candidate_pairs: list[tuple[str, str]] = []
    if has_cred_cue:
        for match in _CRED_PAIR_RE.finditer(claim_text):
            u, p = match.group(1), match.group(2)
            if u.lower() in _NON_CRED_SEGMENTS or p.lower() in _NON_CRED_SEGMENTS:
                continue
            if _PLACEHOLDER_CRED_RE.match(u) or _PLACEHOLDER_CRED_RE.match(p):
                continue
            start = max(0, match.start() - 48)
            end = min(len(claim_text), match.end() + 48)
            if _CRED_CUE_RE.search(claim_text[start:end]):
                candidate_pairs.append((u, p))

    explicit_pwds = [
        m.group(1)
        for m in _EXPLICIT_PWD_RE.finditer(claim_text)
        if not _PLACEHOLDER_CRED_RE.match(m.group(1))
    ]

    unique_basenames = _unique_config_basenames(table)
    for (file_path, scope), group in pairs.items():
        pwd_fact = group.get("pass")
        user_fact = group.get("user")
        if pwd_fact is None or not pwd_fact.is_secret:
            continue
        scope_label = scope or pwd_fact.key
        relevant = _is_scope_relevant(
            scope_label, file_path, finding_file, claim_lower, unique_basenames
        )

        for u, p in candidate_pairs:
            user_matches = user_fact.matches_value(u) if user_fact is not None else False
            pwd_matches = pwd_fact.matches_value(p) or (
                p.endswith(".") and pwd_fact.matches_value(p[:-1])
            )
            if relevant and user_matches and not pwd_matches:
                user_hint = (
                    f"{user_fact.key}={user_fact.value_masked}, "
                    if user_fact is not None and not user_fact.is_secret
                    else ""
                )
                conflicts.append(
                    TruthConflict(
                        code="credential_mismatch",
                        severity="high",
                        message=(
                            f"Claimed credential pair contradicts configured credentials for "
                            f"{scope_label} in {file_path}:{pwd_fact.line_start}."
                        ),
                        file_path=file_path,
                        line_start=pwd_fact.line_start,
                        expected_summary=(
                            f"{user_hint}{pwd_fact.key}={pwd_fact.value_masked} "
                            f"({file_path}:{pwd_fact.line_start})"
                        ),
                    )
                )
                break
            if relevant and user_fact is not None and not (user_matches and pwd_matches):
                user_hint = (
                    f"{user_fact.key}={user_fact.value_masked}, " if not user_fact.is_secret else ""
                )
                conflicts.append(
                    TruthConflict(
                        code="credential_mismatch",
                        severity="high",
                        message=(
                            f"Claimed credential pair does not match configured credentials for "
                            f"{scope_label} in {file_path}:{pwd_fact.line_start}."
                        ),
                        file_path=file_path,
                        line_start=pwd_fact.line_start,
                        expected_summary=(
                            f"{user_hint}{pwd_fact.key}={pwd_fact.value_masked} "
                            f"({file_path}:{pwd_fact.line_start})"
                        ),
                    )
                )
                break

        if relevant and explicit_pwds:
            for claimed in explicit_pwds:
                if not (
                    pwd_fact.matches_value(claimed)
                    or (claimed.endswith(".") and pwd_fact.matches_value(claimed[:-1]))
                ):
                    conflicts.append(
                        TruthConflict(
                            code="credential_mismatch",
                            severity="high",
                            message=(
                                f"Claimed password value contradicts configured {pwd_fact.key} "
                                f"in {file_path}:{pwd_fact.line_start}."
                            ),
                            file_path=file_path,
                            line_start=pwd_fact.line_start,
                            expected_summary=(
                                f"{pwd_fact.key}={pwd_fact.value_masked} "
                                f"({file_path}:{pwd_fact.line_start})"
                            ),
                        )
                    )
                    break

    # Standalone secret facts such as shiro.cookie.cipherKey.
    for fact in table.config_facts:
        if not fact.is_secret or "cipherkey" not in _norm_key(fact.key):
            continue
        if "cipher" not in claim_lower:
            continue
        for claimed in explicit_pwds:
            if not fact.matches_value(claimed):
                conflicts.append(
                    TruthConflict(
                        code="credential_mismatch",
                        severity="high",
                        message=(
                            f"Claimed cipherKey does not match configured {fact.key} "
                            f"in {fact.file_path}:{fact.line_start}."
                        ),
                        file_path=fact.file_path,
                        line_start=fact.line_start,
                        expected_summary=(
                            f"{fact.key}={fact.value_masked} ({fact.file_path}:{fact.line_start})"
                        ),
                    )
                )
                break

    return conflicts


def _check_config_value_conflicts(
    claim_text: str, table: FrameworkTruthTable
) -> list[TruthConflict]:
    conflicts: list[TruthConflict] = []
    for fact in table.config_facts:
        if fact.raw_bool is None:
            continue
        parts = [p for p in fact.key.split(".") if p]
        leaf = parts[-1] if parts else fact.key
        if len(leaf) < 4:
            continue
        if leaf.lower() == "enabled" and len(parts) >= 2:
            parent_variant = re.sub(r"([a-z0-9])([A-Z])", r"\1[-_]?\2", parts[-2])
            key_expr = rf"{parent_variant}[.\s_-]+enabled"
        else:
            key_expr = re.sub(r"([a-z0-9])([A-Z])", r"\1[-_]?\2", leaf)
        pattern = re.compile(
            rf"\b{key_expr}\b\s*(?:=|:|\bis\b)\s*(true|false|enabled|disabled)\b",
            re.IGNORECASE,
        )
        for match in pattern.finditer(claim_text):
            raw_tok = match.group(1).lower()
            claimed_bool = raw_tok in ("true", "enabled")
            if claimed_bool != fact.raw_bool:
                conflicts.append(
                    TruthConflict(
                        code="config_value_mismatch",
                        severity="medium",
                        message=(
                            f"Finding claims {fact.key}={claimed_bool}, contradicting "
                            f"{fact.file_path}:{fact.line_start}."
                        ),
                        file_path=fact.file_path,
                        line_start=fact.line_start,
                        expected_summary=(
                            f"{fact.key}={fact.value_masked} ({fact.file_path}:{fact.line_start})"
                        ),
                    )
                )
                break
    return conflicts


def _extract_claimed_paths(claim_text: str) -> list[str]:
    paths: list[str] = []
    for match in _URL_PATH_RE.finditer(claim_text):
        p = match.group(1).rstrip(".,;:)]}'\"")
        if len(p) < 2 or p.startswith("//"):
            continue
        if _STATIC_EXT_RE.search(p.lower()):
            continue
        if p.startswith(("/Users/", "/home/", "/etc/", "/var/", "/tmp/", "/usr/")):
            continue
        paths.append(_normalize_path(p))
    return sorted(set(paths))


def _check_catch_all_auth_conflicts(
    claim_text: str, table: FrameworkTruthTable
) -> list[TruthConflict]:
    if not _UNAUTH_CLAIM_RE.search(claim_text):
        return []
    catch_all_rules = [
        rule
        for rule in table.filter_rules
        if rule.auth_required and rule.pattern.strip() in ("/**", "/*", "*")
    ]
    if not catch_all_rules:
        return []

    anon_patterns = list(table.anonymous_paths) + [
        r.pattern for r in table.filter_rules if not r.auth_required
    ]
    claimed_paths = _extract_claimed_paths(claim_text)
    if not claimed_paths:
        return []

    conflicts: list[TruthConflict] = []
    primary_rule = catch_all_rules[0]
    for path in claimed_paths:
        if any(_path_matches_pattern(path, anon) for anon in anon_patterns):
            continue
        # Prefer a more specific auth-required rule if one matches.
        covering = next(
            (
                r
                for r in table.filter_rules
                if r.auth_required
                and r.pattern not in ("/**", "/*", "*")
                and _path_matches_pattern(path, r.pattern)
            ),
            primary_rule,
        )
        conflicts.append(
            TruthConflict(
                code="catch_all_auth_contradiction",
                severity="high",
                message=(
                    f"Unauthenticated access claim for {path} is contradicted by auth filter "
                    f"{covering.pattern} = {covering.expression} in "
                    f"{covering.file_path}:{covering.line_start}."
                ),
                file_path=covering.file_path,
                line_start=covering.line_start,
                expected_summary=(
                    f"{covering.pattern} = {covering.expression} (auth_required=True); "
                    f"{path} is not in anonymous_paths"
                ),
            )
        )
        break
    return conflicts


def _check_default_disabled_conflicts(
    finding: Any,
    claim_text: str,
    claim_lower: str,
    table: FrameworkTruthTable,
) -> list[TruthConflict]:
    severity = str(_get_field(finding, "severity", "") or "").lower()
    if severity not in _HIGH_SEVERITIES:
        return []
    if _DEFAULT_DISABLED_ACK_RE.search(claim_text):
        return []

    conflicts: list[TruthConflict] = []
    for flag_key, info in sorted(table.feature_flags.items()):
        if info.get("kind") != "feature" or info.get("enabled") is not False:
            continue
        parts = [p for p in flag_key.split(".") if p]
        leaf = parts[-1] if parts else flag_key
        if leaf.lower() == "enabled" and len(parts) >= 2:
            leaf = parts[-2]
        norm_leaf = _norm_key(leaf)
        matched = False
        if norm_leaf == "debug":
            matched = bool(re.search(r"\bdebug(?:\s+mode)?\b", claim_lower))
        elif len(norm_leaf) >= 6:
            matched = norm_leaf in _norm_key(claim_lower)
        if not matched:
            continue
        conflicts.append(
            TruthConflict(
                code="default_disabled_high_claim",
                severity="high",
                message=(
                    f"Finding claims {severity} severity for feature {flag_key}, which is "
                    f"disabled by default in {info['file_path']}:{info['line_start']}."
                ),
                file_path=str(info["file_path"]),
                line_start=int(info["line_start"]),
                expected_summary=(f"{flag_key}=false ({info['file_path']}:{info['line_start']})"),
            )
        )
    return conflicts


def check_finding_against_truth(
    finding: Any, truth_table: FrameworkTruthTable | None
) -> list[TruthConflict]:
    """Check a CandidateFinding or dict against deterministic repository ground truth."""
    if truth_table is None:
        return []

    claim_text = _extract_finding_claim_text(finding)
    claim_lower = claim_text.lower()
    finding_file = str(_get_field(finding, "file_path", "") or "").replace("\\", "/")

    raw_conflicts: list[TruthConflict] = []
    raw_conflicts.extend(
        _check_credential_conflicts(claim_text, claim_lower, finding_file, truth_table)
    )
    raw_conflicts.extend(_check_config_value_conflicts(claim_text, truth_table))
    raw_conflicts.extend(_check_catch_all_auth_conflicts(claim_text, truth_table))
    raw_conflicts.extend(
        _check_default_disabled_conflicts(finding, claim_text, claim_lower, truth_table)
    )

    seen: set[tuple[str, str, int, str]] = set()
    deduped: list[TruthConflict] = []
    for conflict in raw_conflicts:
        sig = (conflict.code, conflict.file_path, conflict.line_start, conflict.expected_summary)
        if sig not in seen:
            seen.add(sig)
            deduped.append(conflict)
    return deduped


def format_truth_prompt_digest(
    truth_table: FrameworkTruthTable | None,
    target_files: Iterable[str] | None = None,
    *,
    max_chars: int = 3500,
) -> str:
    """Format a compact, strictly secret-redacted ground-truth digest for agent prompts."""
    if truth_table is None or max_chars <= 0:
        return ""
    if not (
        truth_table.frameworks
        or truth_table.config_facts
        or truth_table.filter_rules
        or truth_table.anonymous_paths
        or truth_table.sql_binding_sites
        or truth_table.feature_flags
        or truth_table.notes
    ):
        return ""

    targets = {str(p).replace("\\", "/") for p in (target_files or ()) if p}

    def _priority(file_path: str) -> tuple[int, str]:
        return (0 if file_path in targets else 1, file_path)

    lines: list[str] = ["## Framework Ground-Truth"]
    if truth_table.frameworks:
        lines.append(f"Frameworks: {', '.join(truth_table.frameworks)}")

    if truth_table.config_facts:
        lines.append("Config Facts:")
        for fact in sorted(
            truth_table.config_facts, key=lambda f: (_priority(f.file_path), f.line_start, f.key)
        ):
            lines.append(
                f"- [{fact.framework}] {fact.key} = {fact.value_masked} "
                f"({fact.file_path}:{fact.line_start})"
            )

    if truth_table.filter_rules:
        lines.append("Auth Filter Rules:")
        for rule in sorted(
            truth_table.filter_rules,
            key=lambda r: (
                0 if r.pattern in ("/**", "/*", "*") else 1,
                _priority(r.file_path),
                r.line_start,
                r.pattern,
            ),
        ):
            lines.append(
                f"- [{rule.framework}] {rule.pattern} => {rule.expression} "
                f"(auth_required={rule.auth_required}) ({rule.file_path}:{rule.line_start})"
            )

    if truth_table.anonymous_paths:
        lines.append(f"Anonymous Paths: {', '.join(truth_table.anonymous_paths[:40])}")

    if truth_table.feature_flags:
        lines.append("Feature Flags:")
        for key, info in sorted(truth_table.feature_flags.items()):
            lines.append(
                f"- {key}: enabled={info.get('enabled')} kind={info.get('kind')} "
                f"({info.get('file_path')}:{info.get('line_start')})"
            )

    if truth_table.sql_binding_sites:
        interp_sites = [s for s in truth_table.sql_binding_sites if s.kind == "interpolated"]
        param_count = sum(1 for s in truth_table.sql_binding_sites if s.kind == "parameterized")
        lines.append(
            f"SQL Binding Sites: interpolated={len(interp_sites)}, parameterized={param_count}"
        )
        ordered_interp = sorted(interp_sites, key=lambda s: (_priority(s.file_path), s.line_start))
        for site in ordered_interp[:15]:
            snippet = site.snippet[:100]
            lines.append(f"- [interpolated] {site.file_path}:{site.line_start}: {snippet}")

    if truth_table.notes:
        lines.append("Notes:")
        for note in truth_table.notes[:10]:
            lines.append(f"- {note}")

    result_lines: list[str] = []
    used = 0
    trunc_marker = "... (truncated)"
    for line in lines:
        add_len = len(line) + (1 if result_lines else 0)
        if used + add_len > max_chars:
            if max_chars >= len(trunc_marker):
                while result_lines and used + 1 + len(trunc_marker) > max_chars:
                    removed = result_lines.pop()
                    used -= len(removed) + (1 if result_lines else 0)
                if result_lines:
                    result_lines.append(trunc_marker)
                else:
                    return trunc_marker[:max_chars]
            else:
                return line[:max_chars]
            break
        result_lines.append(line)
        used += add_len
    return "\n".join(result_lines)


def emit_truth_sast_signals(truth_table: FrameworkTruthTable | None) -> list[SastSignal]:
    """Emit deterministic high-confidence SastSignals from framework truth facts.

    Converts every enabled permissive default wildcard CORS feature flag
    (``*.cors.permissive_default``) into a ``CWE-942`` high-severity signal.
    Imports ``SastSignal`` lazily to preserve the zero-cycle import invariant.
    """
    if truth_table is None or not truth_table.feature_flags:
        return []

    from .blackboard.models import SastSignal

    signals: list[SastSignal] = []
    for flag_key, info in sorted(truth_table.feature_flags.items()):
        if not flag_key.endswith(".cors.permissive_default"):
            continue
        if not isinstance(info, dict) or not info.get("enabled"):
            continue
        file_path = str(info.get("file_path") or "").replace("\\", "/").strip()
        if not file_path:
            continue
        line_start = max(1, int(info.get("line_start") or 1))
        framework = str(info.get("framework") or flag_key.split(".", 1)[0]).strip()
        detail = str(info.get("detail") or "").strip()
        rule_id = f"truth-{flag_key}"
        digest = hashlib.sha256(
            f"framework_truth:{rule_id}:{file_path}:{line_start}".encode()
        ).hexdigest()[:16]
        detail_suffix = f" ({detail})" if detail else ""
        message = (
            f"Permissive default wildcard CORS misconfiguration ({flag_key}) enables "
            f"AllowOrigins=['*'] in {framework}{detail_suffix} (CWE-942). "
            "Restrict allowed origins to an explicit allowlist."
        )
        signals.append(
            SastSignal(
                signal_id=f"truth-{digest}",
                tool_name="framework_truth",
                rule_id=rule_id,
                cwe_id="CWE-942",
                severity="high",
                file_path=file_path,
                line_start=line_start,
                line_end=line_start,
                message=message,
                snippet=detail[:_MAX_SNIPPET_CHARS],
                cluster_key=f"CWE-942:{file_path}",
            )
        )
    return signals


__all__ = [
    "ConfigFact",
    "FilterRule",
    "FrameworkTruthTable",
    "SqlBindingSite",
    "TruthConflict",
    "check_finding_against_truth",
    "emit_truth_sast_signals",
    "extract_framework_truth",
    "format_truth_prompt_digest",
]
