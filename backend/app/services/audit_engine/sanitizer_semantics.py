"""Precise sanitizer semantics to distinguish genuine defenses from bypassable fake guards."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Literal

Classification = Literal["strong", "weak_bypassable", "unknown"]

_COMMENT_LINE_RE = re.compile(r"^\s*(?:#|//|/\*|\*)")

_SINK_KIND_ALIASES: dict[str, str] = {
    "path": "path",
    "path_io": "path",
    "path_traversal": "path",
    "file": "path",
    "lfi": "path",
    "sql": "sql",
    "sqli": "sql",
    "sql_exec": "sql",
    "sql_injection": "sql",
    "xss": "xss",
    "html": "xss",
    "dom_xss": "xss",
    "ssrf": "ssrf",
    "cmd": "cmd",
    "cmd_exec": "cmd",
    "command": "cmd",
    "command_injection": "cmd",
    "rce": "cmd",
    "code_eval": "cmd",
    "el": "cmd",
    "ssti": "cmd",
    "regex": "regex",
    "allowlist": "regex",
    "auth": "auth",
    "timing": "auth",
    "crypto": "auth",
    "hmac": "auth",
}

# ---- Path traversal ----
_PATH_PREFIX_CALL_RE = re.compile(
    r"(?:\bstartsWith|\bstartswith|strings\.HasPrefix)\s*\("
)
_PATH_TRAILING_SEP_RE = re.compile(
    r"""(?:\+\s*(?:os\.sep|os\.path\.sep|path\.sep|filepath\.Separator|File\.separator|["'](?:\\|/)["'])"""
    r"""|["'][^"']*(?:/|\\\\)["']\s*\)|`[^`]*/`\s*\)|["'][^"']*(?:/|\\\\)["']\s*[,)])"""
)
_PATH_STRONG_CONTAINMENT_RE = re.compile(
    r"(?:os\.path\.commonpath\s*\(|\bcommonpath\s*\(|\.is_relative_to\s*\(|"
    r"\bos\.OpenRoot\b|\bos\.Root\b)"
)
_PATH_CANON_RE = re.compile(
    r"(?:os\.path\.realpath|filepath\.Clean|path\.resolve|toRealPath|getCanonicalPath|Path\.resolve)"
)
_PATH_BASENAME_RE = re.compile(
    r"(?:os\.path\.basename|path\.basename|filepath\.Base|\bbasename\s*\()"
)
_PATH_ABSPATH_RE = re.compile(r"\bos\.path\.abspath\s*\(")
_PATH_WEAK_REPLACE_RE = re.compile(
    r"""(?:(?:\.replace(?:All|_all)?|str_replace|strings\.Replace(?:All)?|re\.sub)\s*\([^)]*"""
    r"""(?:\.\./|\.\.\\|\\+\.\\+\./|\.\.%2[fF]|%2[eE]%2[eE]))"""
)

# ---- SQL injection ----
_SQL_STRONG_RE = re.compile(
    r"(?:\bprepareStatement\s*\(|\bset(?:String|Int|Long|Double|Object)\s*\(|"
    r"\bsqlx::query\w*\s*\([^)]*\).*\.bind\s*\(|"
    r"\bbind(?:Param|Value|params)\s*\(|"
    r"""\b(?:execute|executemany|query|QueryContext|ExecContext|QueryRowContext)\s*\([^)]*["'][^"']*(?:\?|%s|\$\d+)[^"']*["']\s*,)""",
    re.S,
)
_SQL_WEAK_REPLACE_RE = re.compile(
    r"""(?:\.replace(?:All|_all)?|str_replace|strings\.Replace(?:All)?|re\.sub)\s*\([^)]*["'](?:\\'|'|''|"|--|/\*)["']"""
)
_SQL_WEAK_FUNC_RE = re.compile(r"\b(?:addslashes|mysql_escape_string)\s*\(")
_SQL_BLACKLIST_RE = re.compile(
    r"""(?i)(?:(?:\.replace(?:All|_all)?|re\.sub|preg_replace|str_ireplace)\s*\([^)]*(?:\bSELECT\b|\bUNION\b|\bDROP\b|\bDELETE\b|\bINSERT\b|--)|"""
    r"""(?:SELECT|UNION|DROP|OR\s+1=1).*(?:in\s+|\.includes\s*\(|strings\.Contains))"""
)

# ---- XSS ----
_XSS_STRONG_RE = re.compile(
    r"(?:\bDOMPurify\.sanitize\s*\(|\bmarkupsafe\.escape\s*\(|\bbleach\.clean\s*\(|"
    r"\bnh3\.clean\s*\(|\bhtml\.EscapeString\s*\(|\btemplate\.HTMLEscapeString\s*\(|"
    r"\bescapeHtml\s*\(|\bvalidator\.escape\s*\(|"
    r"\bhtmlspecialchars\s*\([^)]*ENT_QUOTES|"
    r"\bhtml\.escape\s*\((?![^)]*quote\s*=\s*False))",
    re.S,
)
_XSS_HTML_ESCAPE_NO_QUOTE_RE = re.compile(r"\bhtml\.escape\s*\([^)]*quote\s*=\s*False", re.S)
_XSS_WEAK_REPLACE_RE = re.compile(
    r"""(?i)(?:(?:\.replace(?:All|_all)?|re\.sub|str_replace|str_ireplace|preg_replace|strings\.Replace(?:All)?)\s*\([^)]*"""
    r"""(?:<script|</script|onerror|onload|javascript:|["']<["']|["']>["']))"""
)
_XSS_INNERHTML_REGEX_RE = re.compile(r"(?i)\.innerHTML\s*=.*(?:\.replace(?:All)?|re\.sub)\s*\(")

# ---- SSRF ----
_SSRF_STRONG_RE = re.compile(
    r"(?:ipaddress\.ip_address|is_private|is_loopback|is_link_local|"
    r"getaddrinfo|net\.ParseIP|IsPrivate\s*\(|IsLoopback\s*\(|"
    r"\b(?:urlparse|urlsplit|new\s+URL)\b.*\.(?:hostname|host)\s+(?:in|===|==)\s*(?:ALLOWED|ALLOWLIST)|"
    r"(?:ALLOWED_HOSTS|ALLOWLIST_HOSTS|ALLOWED_DOMAINS)\b)"
)
_SSRF_DENY_TARGETS = r"(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254(?:\.\d+\.\d+)?|::1|\[::1\]|metadata\.google|http://169|https://169)"
_SSRF_SUBSTRING_RE = re.compile(
    rf"""(?i)(?:["'][^"']*{_SSRF_DENY_TARGETS}[^"']*["']\s*(?:not\s+)?in\s+\w+|"""
    rf"""\.(?:includes|contains|indexOf)\s*\(\s*["'][^"']*{_SSRF_DENY_TARGETS}|"""
    rf"""strings\.Contains\s*\([^,]+,\s*["'][^"']*{_SSRF_DENY_TARGETS}|"""
    rf"""\w+(?:\.\w+)*\.(?:startswith|startsWith)\s*\(\s*["']https?://(?:169|127|localhost|10\.|192\.168|172\.)|"""
    rf"""strings\.HasPrefix\s*\([^,]+,\s*["']https?://(?:169|127|localhost|10\.|192\.168|172\.))"""
)
_SSRF_DENYLIST_RE = re.compile(
    rf"""(?i)(?:\bin\s*[\(\[\{{][^)\]\}}]*{_SSRF_DENY_TARGETS}|\b(?:BLOCKED|DENY|BLACKLIST)_(?:HOSTS|IPS|DOMAINS|URLS)\b)"""
)
_SSRF_URL_PREFIX_ALLOW_RE = re.compile(
    r"""(?i)\.(?:startswith|startsWith)\s*\(\s*["']https?://[^/"']+["']\s*\)|strings\.HasPrefix\s*\([^,]+,\s*["']https?://[^/"']+["']\s*\)"""
)

# ---- Command / Expression Language ----
_CMD_STRONG_RE = re.compile(
    r"(?:\bshlex\.quote\s*\(|\bescapeshellarg\s*\(|\bSimpleEvaluationContext\b|"
    r"\bshell\s*=\s*False\b|\bsafe_load\s*\(|\bSafeLoader\b|\bSafeConstructor\b)"
)
_CMD_WEAK_REPLACE_RE = re.compile(
    r"""(?:(?:\.replace(?:All|_all)?|re\.sub|str_replace|strings\.Replace(?:All)?)\s*\([^)]*"""
    r"""["'](?:;|&&|\|\||\|`|`|\$\(|\$|\||&)["'])"""
)
_CMD_BLACKLIST_RE = re.compile(
    r"""(?:\b(?:for|if)\b[^:\n]*\b(?:rm|nc|curl|wget|bash|sh|&&|\|\||;|\|)\b.*(?:\bin\b|includes|Contains)|"""
    r"""["'](?:rm|&&|\|\||;|\|)["']\s*(?:not\s+)?in\s+\w+|"""
    r"""\b(?:BAD_CHARS|BLOCKED_CMDS|SHELL_BLACKLIST|FORBIDDEN_CMDS)\b)"""
)

# ---- Regex allowlist ----
_REGEX_FULLMATCH_RE = re.compile(
    r"""\bre\.fullmatch\s*\(\s*(?:r?["']([^"']+)["'])"""
)
_REGEX_SEARCH_OR_MATCH_RE = re.compile(
    r"""\bre\.(search|match)\s*\(\s*(?:r?["']([^"']+)["'])\s*,([^)]*)\)"""
)
_REGEX_GENERIC_MATCH_RE = re.compile(
    r"""(?:\bPattern\.compile\s*\(\s*["']([^"']+)["']|\bregexp\.MatchString\s*\(\s*[`"']([^`"']+)[`"'])"""
)
_TRIVIAL_WILDCARD_RE = re.compile(r"^(?:\^|\\A)?(?:\.\*|\.\+)(?:\$|\\Z)?$")

# ---- Auth / timing-safe comparison ----
_AUTH_STRONG_RE = re.compile(
    r"(?:\bhmac\.compare_digest\s*\(|\bsecrets\.compare_digest\s*\(|"
    r"\bMessageDigest\.isEqual\s*\(|\bcrypto\.timingSafeEqual\s*\(|"
    r"\btimingSafeEqual\s*\(|\bsubtle\.ConstantTimeCompare\s*\(|\bhash_equals\s*\()"
)
_AUTH_SECRET_IDENT = (
    r"(?:token|hmac|sig|signature|digest|mac|secret|api_?key|auth_?code|csrf(?:_token)?|xsrf(?:_token)?|otp|nonce)"
)
_AUTH_NON_SECRET_SUFFIX = r"(?:count|len|length|size|type|id|name|ttl|exp|expiry|expired|url|path|header|format|version|prefix|index|limit|list|s)"
_AUTH_WEAK_EQ_RE = re.compile(
    rf"""(?i)(?:\b(?:\w*_)?{_AUTH_SECRET_IDENT}(?!_?{_AUTH_NON_SECRET_SUFFIX}\b)(?:_[a-z0-9]+)?\s*(?:===?|!==?)\s*(?!None\b|null\b|nil\b|undefined\b|["']["']|\s*""|\s*'')[A-Za-z_$][\w$.]*|"""
    rf"""\b(?:\w*_)?{_AUTH_SECRET_IDENT}(?!_?{_AUTH_NON_SECRET_SUFFIX}\b)(?:_[a-z0-9]+)?\s*\.equals\s*\(\s*(?!null\b|["']["'])[A-Za-z_$][\w$.]*\s*\))"""
)


@dataclass(slots=True, frozen=True)
class SanitizerAssessment:
    """Result of evaluating whether a code guard genuinely neutralizes taint."""

    classification: Classification
    kills_taint: bool
    bypass_reason: str
    recommended_fix: str
    matched_pattern: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _strip_comment_lines(snippet: str) -> str:
    kept = [line for line in snippet.splitlines() if not _COMMENT_LINE_RE.match(line)]
    return "\n".join(kept).strip()


def _normalize_sink_kind(sink_kind: str | None) -> str | None:
    if not sink_kind:
        return None
    key = sink_kind.strip().lower()
    if key == "all":
        return None
    return _SINK_KIND_ALIASES.get(key, key)


def _weak(pattern: str, reason: str, fix: str) -> SanitizerAssessment:
    return SanitizerAssessment(
        classification="weak_bypassable",
        kills_taint=False,
        bypass_reason=reason,
        recommended_fix=fix,
        matched_pattern=pattern,
    )


def _strong(pattern: str, fix: str = "") -> SanitizerAssessment:
    return SanitizerAssessment(
        classification="strong",
        kills_taint=True,
        bypass_reason="",
        recommended_fix=fix,
        matched_pattern=pattern,
    )


def _check_path(text: str) -> SanitizerAssessment | None:
    if _PATH_WEAK_REPLACE_RE.search(text):
        return _weak(
            "single_pass_dotdot_replace",
            "Single non-recursive traversal strip (e.g. replace('../', '')) is bypassed by nested sequences like '....//'.",
            "Canonicalize with os.path.realpath / Path.resolve and verify containment via os.path.commonpath or is_relative_to (or Go os.Root).",
        )
    if _PATH_PREFIX_CALL_RE.search(text):
        if _PATH_STRONG_CONTAINMENT_RE.search(text):
            return _strong("commonpath/is_relative_to")
        if _PATH_TRAILING_SEP_RE.search(text):
            return _strong("prefix_check_with_trailing_separator")
        if _PATH_ABSPATH_RE.search(text) and not _PATH_CANON_RE.search(text):
            return _weak(
                "abspath_startswith_no_sep",
                "os.path.abspath + prefix check without a trailing separator or realpath allows sibling-directory confusion (e.g. /base_evil) and symlink escape.",
                "Use os.path.realpath with os.path.commonpath([base, target]) == base, Path.resolve().is_relative_to(base), or append os.sep after realpath.",
            )
        return _weak(
            "prefix_check_no_trailing_sep",
            "Prefix check (startswith/startsWith/HasPrefix) without a trailing path separator allows sibling-directory bypass (e.g. /data_secret matching /data).",
            "Use os.path.commonpath([base, target]) == base, Path.resolve().is_relative_to(base), Go os.Root, or append a trailing separator after canonicalization.",
        )
    if _PATH_STRONG_CONTAINMENT_RE.search(text):
        return _strong("commonpath/is_relative_to")
    if _PATH_BASENAME_RE.search(text):
        return _strong("basename")
    if _PATH_ABSPATH_RE.search(text):
        return _weak(
            "abspath_without_containment",
            "os.path.abspath does not resolve symlinks and does not enforce base-directory containment.",
            "Resolve symlinks with os.path.realpath and enforce containment with os.path.commonpath([base, target]) == base or Path.resolve().is_relative_to(base).",
        )
    return None


def _check_sql(text: str) -> SanitizerAssessment | None:
    if _SQL_STRONG_RE.search(text):
        return _strong("parameterized_sql")
    if _SQL_WEAK_FUNC_RE.search(text):
        return _weak(
            "addslashes_or_legacy_escape",
            "String escaping functions like addslashes are charset- and context-dependent and fail on unquoted/numeric SQL contexts.",
            "Use parameterized queries / prepared statements with bound placeholders.",
        )
    if _SQL_BLACKLIST_RE.search(text):
        return _weak(
            "sql_keyword_blacklist",
            "SQL keyword blacklist/stripping is trivially bypassed via casing, comments, whitespace, or nested keywords (e.g. SELSELECTECT).",
            "Use parameterized queries / prepared statements instead of keyword blacklists.",
        )
    if _SQL_WEAK_REPLACE_RE.search(text):
        return _weak(
            "sql_char_replace",
            "Ad-hoc quote/comment replacement does not protect unquoted SQL contexts, identifiers, or encoding mismatches.",
            "Use parameterized queries / prepared statements with bound placeholders.",
        )
    return None


def _check_xss(text: str) -> SanitizerAssessment | None:
    if _XSS_HTML_ESCAPE_NO_QUOTE_RE.search(text):
        return _weak(
            "html_escape_quote_false",
            "html.escape(..., quote=False) leaves quotes unescaped, enabling HTML attribute injection.",
            "Use html.escape(val, quote=True), markupsafe.escape, or DOMPurify.sanitize for HTML fragments.",
        )
    if _XSS_INNERHTML_REGEX_RE.search(text):
        return _weak(
            "innerhtml_regex_strip",
            "Assigning regex-stripped input to innerHTML is bypassed by alternate tags, event handlers, or nested markup.",
            "Use textContent or sanitize with DOMPurify.sanitize before HTML insertion.",
        )
    if _XSS_WEAK_REPLACE_RE.search(text):
        return _weak(
            "xss_partial_replace",
            "Stripping only '<', '>', or '<script>' is bypassed by nested tags, alternate event handlers (onerror/onload), or attribute contexts.",
            "Use context-aware escaping (html.escape(..., quote=True), markupsafe.escape), framework autoescape, or DOMPurify.sanitize.",
        )
    if _XSS_STRONG_RE.search(text):
        return _strong("html_escape/dompurify")
    return None


def _check_ssrf(text: str) -> SanitizerAssessment | None:
    if _SSRF_SUBSTRING_RE.search(text):
        return _weak(
            "ssrf_substring_or_prefix_denylist",
            "Substring or prefix URL checks are bypassed via alternate IP encodings (decimal/hex/octal/IPv6), redirects, or DNS rebinding.",
            "Parse the URL, enforce an explicit hostname allowlist, resolve DNS once, and block private/loopback/link-local IP ranges.",
        )
    if _SSRF_DENYLIST_RE.search(text) and not _SSRF_STRONG_RE.search(text):
        return _weak(
            "ssrf_denylist_no_dns_ip_check",
            "Host denylist without DNS resolution and IP-range validation is bypassed by redirects, DNS rebinding, or alternate IP notations.",
            "Resolve DNS and reject private/loopback/link-local/metadata IP ranges (and validate redirects) or use a strict hostname allowlist.",
        )
    if _SSRF_URL_PREFIX_ALLOW_RE.search(text) and not _SSRF_STRONG_RE.search(text):
        return _weak(
            "ssrf_url_prefix_no_boundary",
            "URL prefix check without scheme+host parsing or trailing slash allows host-confusion bypass (e.g. https://allowed.com.evil.test).",
            "Parse URL with urlparse/new URL, validate scheme and exact hostname against an allowlist, and verify resolved IPs.",
        )
    if _SSRF_STRONG_RE.search(text):
        return _strong("ssrf_ip_or_host_allowlist")
    return None


def _check_cmd(text: str) -> SanitizerAssessment | None:
    if _CMD_WEAK_REPLACE_RE.search(text):
        return _weak(
            "cmd_metachar_replace",
            "Stripping individual shell metacharacters (e.g. ';', '|', '&&') misses alternative injection vectors such as newlines, command substitution, or argument injection.",
            "Pass an argument list with shell=False (or execFile/Command::new without a shell); if shell syntax is unavoidable, use shlex.quote.",
        )
    if _CMD_BLACKLIST_RE.search(text):
        return _weak(
            "cmd_blacklist",
            "Command/operator blacklists are bypassed with quoting, escapes, alternate binaries, or newlines.",
            "Use an argument array with shell=False, strict allowlists, shlex.quote, or SimpleEvaluationContext for expressions.",
        )
    if _CMD_STRONG_RE.search(text):
        return _strong("shell_safe/shlex_quote/simple_eval")
    return None


def _check_regex(text: str, lang: str | None) -> SanitizerAssessment | None:
    fm = _REGEX_FULLMATCH_RE.search(text)
    if fm:
        pat = fm.group(1)
        if _TRIVIAL_WILDCARD_RE.match(pat):
            return _weak(
                "regex_trivial_wildcard",
                "Allowlist regex matches arbitrary input (.* / .+).",
                "Replace with a restrictive anchored character-class/enum allowlist using re.fullmatch.",
            )
        return _strong("re.fullmatch_allowlist")

    m = _REGEX_SEARCH_OR_MATCH_RE.search(text)
    if m:
        fn_name, pat, tail = m.group(1), m.group(2), m.group(3)
        multiline = bool(re.search(r"\bre\.(?:M|MULTILINE)\b", tail)) or "(?m)" in pat
        has_start = pat.startswith(("^", r"\A"))
        has_strict_end = pat.endswith(r"\Z")
        has_dollar_end = pat.endswith("$") and not pat.endswith(r"\$")
        if multiline:
            return _weak(
                "regex_multiline_anchor_bypass",
                "Multiline mode lets ^/$ match any line inside a multi-line payload, bypassing allowlist validation.",
                "Remove re.MULTILINE and use re.fullmatch or \\A...\\Z anchors.",
            )
        if fn_name == "search" and not (has_start and (has_strict_end or has_dollar_end)):
            return _weak(
                "regex_unanchored_search",
                "Unanchored re.search allows arbitrary prefix/suffix payloads alongside a matching substring.",
                "Use re.fullmatch with an anchored allowlist pattern (or \\A...\\Z).",
            )
        if fn_name == "match" and not has_strict_end:
            if has_dollar_end and (lang is None or lang.lower() in {"python", "py"}):
                return _weak(
                    "regex_match_dollar_newline_bypass",
                    "In Python, re.match with '$' allows a trailing newline (e.g. 'valid\\n'), bypassing strict allowlist checks.",
                    "Use re.fullmatch(pattern, value) or anchor the end with \\Z instead of '$'.",
                )
            if not has_dollar_end:
                return _weak(
                    "regex_match_unanchored_end",
                    "re.match only anchors the start of the string; trailing malicious suffixes still pass.",
                    "Use re.fullmatch(pattern, value) or anchor the end with \\Z.",
                )
        if has_start and has_strict_end:
            return _strong("regex_strict_anchored_allowlist")

    gm = _REGEX_GENERIC_MATCH_RE.search(text)
    if gm:
        pat = gm.group(1) or gm.group(2) or ""
        if pat and not (pat.startswith(("^", r"\A")) and pat.endswith(("$", r"\Z"))):
            return _weak(
                "regex_unanchored_pattern",
                "Allowlist regex is missing start/end anchors, allowing arbitrary prefix or suffix injection.",
                "Anchor the entire pattern with ^...$ (or \\A...\\Z) and match the full input.",
            )
        if pat and not _TRIVIAL_WILDCARD_RE.match(pat):
            return _strong("regex_anchored_allowlist")
    return None


def _check_auth(text: str) -> SanitizerAssessment | None:
    if _AUTH_STRONG_RE.search(text):
        return _strong("constant_time_compare")
    if _AUTH_WEAK_EQ_RE.search(text):
        return _weak(
            "non_constant_time_secret_compare",
            "Plain equality comparison on tokens, HMACs, or signatures leaks timing information byte-by-byte.",
            "Use hmac.compare_digest (Python), crypto.timingSafeEqual (Node), MessageDigest.isEqual (Java), or subtle.ConstantTimeCompare (Go).",
        )
    return None


def assess_sanitizer(
    code_line_or_snippet: str,
    sink_kind: str | None = None,
    lang: str | None = None,
) -> SanitizerAssessment:
    """Classify a candidate sanitizer or guard snippet as strong, weak_bypassable, or unknown."""
    text = _strip_comment_lines(code_line_or_snippet or "")
    if not text:
        return SanitizerAssessment("unknown", False, "", "", "")

    norm_sink = _normalize_sink_kind(sink_kind)
    checkers = {
        "path": lambda: _check_path(text),
        "sql": lambda: _check_sql(text),
        "xss": lambda: _check_xss(text),
        "ssrf": lambda: _check_ssrf(text),
        "cmd": lambda: _check_cmd(text),
        "regex": lambda: _check_regex(text, lang),
        "auth": lambda: _check_auth(text),
    }

    if norm_sink is not None and norm_sink in checkers:
        ordered = [norm_sink]
        if norm_sink != "auth":
            ordered.append("regex")
    else:
        ordered = ["auth", "path", "sql", "xss", "ssrf", "cmd", "regex"]

    first_strong: SanitizerAssessment | None = None
    for name in ordered:
        result = checkers[name]()
        if result is None:
            continue
        if result.classification == "weak_bypassable":
            return result
        if first_strong is None:
            first_strong = result

    if first_strong is not None:
        return first_strong
    return SanitizerAssessment("unknown", False, "", "", "")


__all__ = [
    "Classification",
    "SanitizerAssessment",
    "assess_sanitizer",
]
